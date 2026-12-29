package com.jakob.eloquence33.service

import android.media.AudioFormat
import android.os.SystemClock
import android.speech.tts.SynthesisCallback
import android.speech.tts.SynthesisRequest
import android.speech.tts.TextToSpeech
import android.speech.tts.TextToSpeechService
import android.speech.tts.Voice
import android.util.Log
import com.jakob.eloquence33.engine.EloquenceEngineManager
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class EloquenceTtsService : TextToSpeechService() {
    companion object {
        private const val TAG = "Eloq33Service"
    }

    private val stopRequested = AtomicBoolean(false)
    @Volatile
    private var activeStopLatch: CountDownLatch? = null
    @Volatile
    private var currentLang: String = "deu"
    @Volatile
    private var currentCountry: String = "DEU"
    @Volatile
    private var currentVoiceName: String? = null

    override fun onCreate() {
        super.onCreate()
        EloquenceEngineManager.ensureInitialized(applicationContext)
    }

    override fun onIsLanguageAvailable(lang: String?, country: String?, variant: String?): Int {
        val normLang = EloquenceEngineManager.normalizeLang(lang)
        val normCountry = EloquenceEngineManager.normalizeCountry(country)
        val voices = EloquenceEngineManager.getVoices(applicationContext)
        val hasLang = voices.any { it.locale.language.equals(normLang, ignoreCase = true) }
        if (!hasLang) return TextToSpeech.LANG_NOT_SUPPORTED
        if (normCountry.isNotEmpty()) {
            val hasCountry = voices.any {
                it.locale.language.equals(normLang, ignoreCase = true) &&
                    it.locale.country.equals(normCountry, ignoreCase = true)
            }
            if (hasCountry) return TextToSpeech.LANG_COUNTRY_AVAILABLE
        }
        return TextToSpeech.LANG_AVAILABLE
    }

    override fun onGetLanguage(): Array<String> = arrayOf(currentLang, currentCountry, "")

    override fun onLoadLanguage(lang: String?, country: String?, variant: String?): Int {
        val avail = onIsLanguageAvailable(lang, country, variant)
        if (avail >= TextToSpeech.LANG_AVAILABLE) {
            currentLang = lang ?: "deu"
            currentCountry = country ?: ""
        }
        return avail
    }

    override fun onGetVoices(): MutableList<Voice> {
        val voices = EloquenceEngineManager.getVoices(applicationContext)
        return voices.map { v ->
            Voice(
                v.id,
                v.locale,
                Voice.QUALITY_HIGH,
                Voice.LATENCY_VERY_LOW,
                false,
                emptySet()
            )
        }.toMutableList()
    }

    override fun onIsValidVoiceName(voiceName: String?): Int {
        if (voiceName.isNullOrBlank()) return TextToSpeech.ERROR
        val voices = EloquenceEngineManager.getVoices(applicationContext)
        return if (voices.any { it.id.equals(voiceName, ignoreCase = true) }) {
            TextToSpeech.SUCCESS
        } else {
            TextToSpeech.ERROR
        }
    }

    override fun onLoadVoice(voiceName: String?): Int {
        if (onIsValidVoiceName(voiceName) == TextToSpeech.SUCCESS) {
            val prev = currentVoiceName
            currentVoiceName = voiceName
            // If the system/screenreader explicitly changed voices after initial load, remember it
            if (prev != null && !prev.equals(voiceName, ignoreCase = true)) {
                EloquenceEngineManager.setExplicitSystemVoice(applicationContext, voiceName)
            }
            Log.i(TAG, "onLoadVoice($voiceName) prev=$prev")
            return TextToSpeech.SUCCESS
        }
        return TextToSpeech.ERROR
    }

    override fun onGetDefaultVoiceNameFor(lang: String?, country: String?, variant: String?): String {
        val v = EloquenceEngineManager.findVoice(applicationContext, null, lang, country)
        return v?.id ?: "de-de-steffen-1"
    }

    override fun onStop() {
        stopRequested.set(true)
        activeStopLatch?.countDown()
        EloquenceEngineManager.stop()
    }

    override fun onSynthesizeText(request: SynthesisRequest?, callback: SynthesisCallback?) {
        if (request == null || callback == null) return
        val stopLatch = CountDownLatch(1)
        activeStopLatch = stopLatch
        stopRequested.set(false)

        try {
            val text = request.charSequenceText?.toString().orEmpty()
                .trim { it.isWhitespace() || it == '\u00A0' }
            val voice = EloquenceEngineManager.findVoice(
                context = applicationContext,
                voiceName = request.voiceName ?: currentVoiceName,
                lang = request.language,
                country = request.country
            )
            if (voice == null) {
                Log.e(TAG, "No Eloquence voice available")
                callback.error()
                return
            }

            if (callback.start(
                    EloquenceEngineManager.SAMPLE_RATE_HZ,
                    AudioFormat.ENCODING_PCM_16BIT,
                    1
                ) != TextToSpeech.SUCCESS
            ) {
                return
            }

            if (text.isEmpty()) {
                callback.done()
                return
            }

            val settings = EloquenceEngineManager.loadSettings(applicationContext)
            val reqRate = (request.speechRate.takeIf { it > 0 } ?: 100) / 100.0f
            val reqPitch = (request.pitch.takeIf { it > 0 } ?: 100) / 100.0f
            val maxBuf = callback.maxBufferSize.coerceAtLeast(1024)
            var totalBytes = 0
            var firstChunkTimeMs = 0L
            Log.i(TAG, "onSynthesizeText voice=${voice.id} reqVoice=${request.voiceName} reqLang=${request.language}-${request.country} len=${text.length} rate=$reqRate pitch=$reqPitch")

            val ok = EloquenceEngineManager.synthesize(
                context = applicationContext,
                text = text,
                voice = voice,
                settings = settings,
                systemRateScale = reqRate,
                systemPitchScale = reqPitch
            ) { pcm, byteCount ->
                if (stopRequested.get()) return@synthesize false
                if (firstChunkTimeMs == 0L && byteCount > 0) {
                    firstChunkTimeMs = SystemClock.elapsedRealtime()
                }
                var offset = 0
                while (offset < byteCount) {
                    if (stopRequested.get()) return@synthesize false
                    val chunk = minOf(maxBuf, byteCount - offset)
                    val res = callback.audioAvailable(pcm, offset, chunk)
                    if (res != TextToSpeech.SUCCESS) {
                        stopRequested.set(true)
                        return@synthesize false
                    }
                    offset += chunk
                    totalBytes += chunk
                }
                true
            }

            // Hold callback.done() until ~60 ms before AudioTrack finishes playing (only for live
            // playback >= 8704 bytes where AudioTrack.play() has already started). This keeps
            // Android's AudioPlaybackHandler in SynthesisPlaybackQueueItem.take() — which wakes in
            // <1 ms on stop() — instead of entering BlockingAudioTrack.blockUntilCompletion()'s
            // uninterruptible ~350 ms Thread.sleep() at 11,025 Hz.
            val isFileCallback = callback.javaClass.simpleName.contains("File", ignoreCase = true)
            if (ok && !stopRequested.get() && !isFileCallback && totalBytes >= 8704 && firstChunkTimeMs > 0L) {
                val totalAudioMs = (totalBytes.toLong() / 2L) * 1000L / EloquenceEngineManager.SAMPLE_RATE_HZ
                val elapsedMs = SystemClock.elapsedRealtime() - firstChunkTimeMs
                val waitMs = (totalAudioMs - elapsedMs - 60L).coerceAtMost(900L)
                if (waitMs > 0L) {
                    try {
                        stopLatch.await(waitMs, TimeUnit.MILLISECONDS)
                    } catch (_: InterruptedException) {
                        stopRequested.set(true)
                    }
                }
            }

            Log.i(TAG, "onSynthesizeText done ok=$ok stopped=${stopRequested.get()} bytes=$totalBytes")

            if (stopRequested.get() || !ok) {
                callback.error()
            } else {
                callback.done()
            }
        } finally {
            if (activeStopLatch === stopLatch) {
                activeStopLatch = null
            }
        }
    }
}
