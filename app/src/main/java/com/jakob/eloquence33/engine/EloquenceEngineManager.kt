package com.jakob.eloquence33.engine

import android.content.Context
import android.net.Uri
import android.util.Log
import androidx.documentfile.provider.DocumentFile
import java.io.File
import java.io.FileOutputStream
import java.util.Locale

data class EloquenceVoice(
    val dialectId: Int,
    val voiceIndex: Int,
    val bcp47: String,
    val langName: String,
    val voiceName: String,
    val synFile: String,
    val headSize: Int = 50,
    val pitch: Int = 65,
    val pitchFluctuation: Int = 34,
    val roughness: Int = 0,
    val breathiness: Int = 30,
    val speed: Int = 50,
    val volume: Int = 92
) {
    val id: String
        get() = "${bcp47.lowercase(Locale.ROOT)}-${voiceName.lowercase(Locale.ROOT).replace(" ", "_")}-$voiceIndex"

    val locale: Locale
        get() = Locale.forLanguageTag(bcp47)

    val displayName: String
        get() = "$voiceName ($langName)"
}

data class EloquenceSettings(
    val selectedVoiceId: String = "de-de-steffen-1",
    val useCustomParams: Boolean = false,
    val rateScale: Float = 1.0f,
    val pitchScale: Float = 1.0f,
    val speed: Int = 50,
    val pitch: Int = 65,
    val pitchFluctuation: Int = 34,
    val headSize: Int = 50,
    val roughness: Int = 0,
    val breathiness: Int = 30,
    val volume: Int = 92
)

object EloquenceEngineManager {
    private const val TAG = "Eloq33Mgr"
    private const val PREFS_NAME = "eloq33_prefs"
    private const val CORE_ASSET_DIR = "eloq33"

    const val SAMPLE_RATE_HZ = 11025

    private val lock = Any()
    @Volatile
    private var voicesCache: List<EloquenceVoice> = emptyList()

    fun getCoreDir(context: Context): File = File(context.filesDir, "eloq33_core")
    fun getImportedDir(context: Context): File = File(context.filesDir, "imported_voices")

    fun ensureInitialized(context: Context, forceReload: Boolean = false): Boolean {
        synchronized(lock) {
            if (!forceReload && EloquenceNative.nativeIsInitialized()) {
                if (voicesCache.isEmpty()) refreshVoicesLocked()
                return true
            }
            val coreDir = getCoreDir(context)
            coreDir.mkdirs()
            extractBundledAssets(context, coreDir)

            val ok = EloquenceNative.nativeInit(coreDir.absolutePath, emptyArray())
            if (ok) {
                refreshVoicesLocked()
                Log.i(TAG, "Native ARM64 Eloquence ${EloquenceNative.nativeGetVersion()} ready with ${voicesCache.size} voices")
            } else {
                Log.e(TAG, "Init failed: ${EloquenceNative.nativeGetLastError()}")
            }
            return ok
        }
    }

    private fun extractBundledAssets(context: Context, outDir: File) {
        val assetList = context.assets.list(CORE_ASSET_DIR) ?: return
        for (name in assetList) {
            val outFile = File(outDir, name)
            val assetSize = try {
                context.assets.openFd("$CORE_ASSET_DIR/$name").use { it.length }
            } catch (_: Exception) {
                -1L
            }
            if (outFile.exists() && outFile.length() > 0 && (assetSize < 0 || outFile.length() == assetSize)) {
                continue
            }
            context.assets.open("$CORE_ASSET_DIR/$name").use { input ->
                FileOutputStream(outFile).use { output ->
                    input.copyTo(output)
                }
            }
        }
    }

    private fun refreshVoicesLocked() {
        val raw = EloquenceNative.nativeGetVoices()
        voicesCache = raw.mapNotNull { line ->
            val parts = line.split("|")
            if (parts.size < 6) return@mapNotNull null
            EloquenceVoice(
                dialectId = parts[0].toIntOrNull() ?: return@mapNotNull null,
                voiceIndex = parts[1].toIntOrNull() ?: 1,
                bcp47 = parts[2],
                langName = parts[3],
                voiceName = parts[4],
                synFile = parts[5],
                headSize = parts.getOrNull(6)?.toIntOrNull() ?: 50,
                pitch = parts.getOrNull(7)?.toIntOrNull() ?: 65,
                pitchFluctuation = parts.getOrNull(8)?.toIntOrNull() ?: 34,
                roughness = parts.getOrNull(9)?.toIntOrNull() ?: 0,
                breathiness = parts.getOrNull(10)?.toIntOrNull() ?: 30,
                speed = parts.getOrNull(11)?.toIntOrNull() ?: 50,
                volume = parts.getOrNull(12)?.toIntOrNull() ?: 92
            )
        }
    }

    fun getVoices(context: Context): List<EloquenceVoice> {
        ensureInitialized(context)
        return voicesCache
    }

    fun getVersion(context: Context): String {
        ensureInitialized(context)
        return EloquenceNative.nativeGetVersion()
    }

    fun getLastError(): String = EloquenceNative.nativeGetLastError()

    fun getImportedFiles(context: Context): List<String> {
        val dir = getImportedDir(context)
        return dir.listFiles()
            ?.filter { it.isFile }
            ?.map { it.name }
            ?.sorted()
            ?: emptyList()
    }

    fun importVoiceFolder(context: Context, treeUri: Uri): Int {
        val tree = DocumentFile.fromTreeUri(context, treeUri) ?: return 0
        val outDir = getImportedDir(context)
        outDir.mkdirs()

        var importedCount = 0
        fun scanDir(dir: DocumentFile) {
            for (child in dir.listFiles()) {
                if (child.isDirectory) {
                    scanDir(child)
                } else if (child.isFile) {
                    val name = child.name ?: continue
                    val lower = name.lowercase(Locale.ROOT)
                    if (lower.endsWith(".syn") || lower.endsWith(".dic") ||
                        lower == "eci32d.dll" || lower == "cw3220mt.dll"
                    ) {
                        val target = File(outDir, lower)
                        context.contentResolver.openInputStream(child.uri)?.use { input ->
                            FileOutputStream(target).use { output ->
                                input.copyTo(output)
                            }
                        }
                        importedCount++
                        Log.i(TAG, "Imported voice file: $name -> ${target.absolutePath}")
                    }
                }
            }
        }
        scanDir(tree)

        if (importedCount > 0) {
            ensureInitialized(context, forceReload = true)
        }
        return importedCount
    }

    fun clearImportedVoices(context: Context) {
        synchronized(lock) {
            getImportedDir(context).listFiles()?.forEach { it.delete() }
            ensureInitialized(context, forceReload = true)
        }
    }

    fun loadSettings(context: Context): EloquenceSettings {
        val p = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return EloquenceSettings(
            selectedVoiceId = p.getString("voice_id", "de-de-steffen-1") ?: "de-de-steffen-1",
            useCustomParams = p.getBoolean("use_custom", false),
            rateScale = p.getFloat("rate_scale", 1.0f),
            pitchScale = p.getFloat("pitch_scale", 1.0f),
            speed = p.getInt("speed", 50),
            pitch = p.getInt("pitch", 65),
            pitchFluctuation = p.getInt("pitch_fluct", 34),
            headSize = p.getInt("head_size", 50),
            roughness = p.getInt("roughness", 0),
            breathiness = p.getInt("breathiness", 30),
            volume = p.getInt("volume", 92)
        )
    }

    fun saveSettings(context: Context, s: EloquenceSettings) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit()
            .putString("voice_id", s.selectedVoiceId)
            .putBoolean("use_custom", s.useCustomParams)
            .putFloat("rate_scale", s.rateScale)
            .putFloat("pitch_scale", s.pitchScale)
            .putInt("speed", s.speed)
            .putInt("pitch", s.pitch)
            .putInt("pitch_fluct", s.pitchFluctuation)
            .putInt("head_size", s.headSize)
            .putInt("roughness", s.roughness)
            .putInt("breathiness", s.breathiness)
            .putInt("volume", s.volume)
            .apply()
    }

    fun savePreferredVoiceForLanguage(context: Context, voice: EloquenceVoice) {
        val bcpKey = "voice_bcp_${voice.bcp47.lowercase(Locale.ROOT)}"
        val langKey = "voice_lang_${voice.locale.language.lowercase(Locale.ROOT)}"
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit()
            .putString(bcpKey, voice.id)
            .putString(langKey, voice.id)
            .remove("explicit_sys_voice")
            .apply()
    }

    fun setExplicitSystemVoice(context: Context, voiceName: String?) {
        val ed = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit()
        if (voiceName.isNullOrBlank()) ed.remove("explicit_sys_voice")
        else ed.putString("explicit_sys_voice", voiceName)
        ed.apply()
    }

    fun getExplicitSystemVoice(context: Context): String? =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).getString("explicit_sys_voice", null)

    fun getPreferredVoiceForLanguage(
        context: Context,
        lang: String?,
        country: String?
    ): EloquenceVoice? {
        val voices = getVoices(context)
        if (voices.isEmpty()) return null
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val reqLang = normalizeLang(lang)
        val reqCountry = normalizeCountry(country)
        if (reqLang.isNotEmpty() && reqCountry.isNotEmpty()) {
            val bcpId = prefs.getString("voice_bcp_${reqLang}-${reqCountry.lowercase(Locale.ROOT)}", null)
            if (!bcpId.isNullOrBlank()) {
                voices.firstOrNull { it.id.equals(bcpId, ignoreCase = true) }?.let { return it }
            }
        }
        if (reqLang.isNotEmpty()) {
            val langId = prefs.getString("voice_lang_$reqLang", null)
            if (!langId.isNullOrBlank()) {
                voices.firstOrNull { it.id.equals(langId, ignoreCase = true) }?.let { return it }
            }
        }
        return null
    }

    fun findVoice(
        context: Context,
        voiceName: String?,
        lang: String?,
        country: String?
    ): EloquenceVoice? {
        val voices = getVoices(context)
        if (voices.isEmpty()) return null

        val explicitSys = getExplicitSystemVoice(context)

        // 1. If the screenreader/Android explicitly switched voices via onLoadVoice(), honor it
        if (!voiceName.isNullOrBlank() && !explicitSys.isNullOrBlank() &&
            voiceName.equals(explicitSys, ignoreCase = true)
        ) {
            voices.firstOrNull { it.id.equals(voiceName, ignoreCase = true) }?.let { return it }
            voices.firstOrNull { it.voiceName.equals(voiceName, ignoreCase = true) }?.let { return it }
        }

        // 2. If the request explicitly names a non-default voice (voiceIndex != 1), honor it
        if (!voiceName.isNullOrBlank()) {
            val reqMatch = voices.firstOrNull { it.id.equals(voiceName, ignoreCase = true) }
                ?: voices.firstOrNull { it.voiceName.equals(voiceName, ignoreCase = true) }
            if (reqMatch != null && reqMatch.voiceIndex != 1) {
                return reqMatch
            }
        }

        // 3. Honor the user's preferred voice chosen in the Eloquence 3.3 app for this language
        val reqLang = normalizeLang(lang)
        val reqCountry = normalizeCountry(country)
        if (reqLang.isNotEmpty()) {
            getPreferredVoiceForLanguage(context, lang, country)?.let { return it }
        } else if (!voiceName.isNullOrBlank()) {
            val reqMatch = voices.firstOrNull { it.id.equals(voiceName, ignoreCase = true) }
            if (reqMatch != null) {
                getPreferredVoiceForLanguage(context, reqMatch.locale.language, reqMatch.locale.country)?.let { return it }
            }
        }

        val settings = loadSettings(context)
        val savedVoice = voices.firstOrNull { it.id == settings.selectedVoiceId }

        if (reqLang.isNotEmpty()) {
            if (savedVoice != null &&
                savedVoice.locale.language.equals(reqLang, ignoreCase = true) &&
                (reqCountry.isEmpty() || savedVoice.locale.country.equals(reqCountry, ignoreCase = true))
            ) {
                return savedVoice
            }
            if (reqCountry.isNotEmpty()) {
                voices.firstOrNull {
                    it.locale.language.equals(reqLang, ignoreCase = true) &&
                        it.locale.country.equals(reqCountry, ignoreCase = true)
                }?.let { return it }
            }
            voices.firstOrNull {
                it.locale.language.equals(reqLang, ignoreCase = true)
            }?.let { return it }
        }

        if (!voiceName.isNullOrBlank()) {
            voices.firstOrNull { it.id.equals(voiceName, ignoreCase = true) }?.let { return it }
            voices.firstOrNull { it.voiceName.equals(voiceName, ignoreCase = true) }?.let { return it }
        }

        return savedVoice ?: voices.firstOrNull { it.bcp47.equals("de-DE", ignoreCase = true) } ?: voices.first()
    }

    fun normalizeLang(lang: String?): String {
        return when (lang?.lowercase(Locale.ROOT)?.trim()) {
            "de", "deu", "ger" -> "de"
            "en", "eng" -> "en"
            "es", "spa" -> "es"
            "fr", "fra", "fre" -> "fr"
            "it", "ita" -> "it"
            "pt", "por" -> "pt"
            "fi", "fin" -> "fi"
            else -> lang?.lowercase(Locale.ROOT)?.take(2) ?: ""
        }
    }

    fun normalizeCountry(country: String?): String {
        return when (country?.uppercase(Locale.ROOT)?.trim()) {
            "DE", "DEU" -> "DE"
            "AT", "AUT" -> "AT"
            "CH", "CHE" -> "CH"
            "US", "USA" -> "US"
            "GB", "GBR", "UK" -> "GB"
            "ES", "ESP" -> "ES"
            "MX", "MEX" -> "MX"
            "FR", "FRA" -> "FR"
            "CA", "CAN" -> "CA"
            "IT", "ITA" -> "IT"
            "BR", "BRA" -> "BR"
            "FI", "FIN" -> "FI"
            else -> country?.uppercase(Locale.ROOT)?.take(2) ?: ""
        }
    }

    fun synthesize(
        context: Context,
        text: String,
        voice: EloquenceVoice,
        settings: EloquenceSettings,
        systemRateScale: Float = 1.0f,
        systemPitchScale: Float = 1.0f,
        onChunk: (ByteArray, Int) -> Boolean
    ): Boolean {
        if (!ensureInitialized(context)) return false
        val effectiveRate = (settings.rateScale * systemRateScale).coerceIn(0.25f, 5.0f)
        val effectivePitch = (settings.pitchScale * systemPitchScale).coerceIn(0.25f, 2.0f)

        return EloquenceNative.nativeSynthesize(
            text = text,
            dialectId = voice.dialectId,
            voiceIndex = voice.voiceIndex,
            useCustomParams = settings.useCustomParams,
            rateScale = effectiveRate,
            pitchScale = effectivePitch,
            speed = settings.speed.coerceIn(0, 100),
            pitch = settings.pitch.coerceIn(0, 100),
            pitchFluctuation = settings.pitchFluctuation,
            headSize = settings.headSize,
            roughness = settings.roughness,
            breathiness = settings.breathiness,
            volume = settings.volume,
            callback = EloquenceNative.AudioChunkCallback { pcm, count ->
                onChunk(pcm, count)
            }
        )
    }

    fun stop() {
        EloquenceNative.nativeStop()
    }
}
