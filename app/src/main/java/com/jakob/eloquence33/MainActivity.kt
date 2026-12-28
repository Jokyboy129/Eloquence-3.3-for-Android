package com.jakob.eloquence33

import android.content.Intent
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioTrack
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.jakob.eloquence33.engine.EloquenceEngineManager
import com.jakob.eloquence33.engine.EloquenceSettings
import com.jakob.eloquence33.engine.EloquenceVoice
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.roundToInt

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            val colors = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()
            MaterialTheme(colorScheme = colors) {
                EloquenceMainScreen()
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun EloquenceMainScreen() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var statusText by remember { mutableStateOf("Initializing Eloquence 3.3...") }
    var voices by remember { mutableStateOf<List<EloquenceVoice>>(emptyList()) }
    var settings by remember { mutableStateOf(EloquenceEngineManager.loadSettings(context)) }
    var sampleText by remember {
        mutableStateOf("Hallo Welt! Dies ist Eloquence drei Punkt drei auf Android.")
    }
    var isSpeaking by remember { mutableStateOf(false) }
    val stopPlayback = remember { AtomicBoolean(false) }

    fun reloadEngine(force: Boolean) {
        scope.launch {
            statusText = "Loading Eloquence 3.3 engine..."
            val (ok, ver, vList) = withContext(Dispatchers.IO) {
                val initOk = EloquenceEngineManager.ensureInitialized(context, forceReload = force)
                val v = if (initOk) EloquenceEngineManager.getVersion(context) else ""
                val list = if (initOk) EloquenceEngineManager.getVoices(context) else emptyList()
                Triple(initOk, v, list)
            }
            voices = vList
            statusText = if (ok) {
                "Native ARM64 engine ready: Eloquence $ver (${vList.size} voices)"
            } else {
                "Init error: ${EloquenceEngineManager.getLastError()}"
            }
        }
    }

    LaunchedEffect(Unit) {
        reloadEngine(force = false)
    }

    val selectedVoice = voices.firstOrNull { it.id == settings.selectedVoiceId }
        ?: voices.firstOrNull { it.bcp47.equals("de-DE", ignoreCase = true) }
        ?: voices.firstOrNull()

    fun updateSettings(newSettings: EloquenceSettings) {
        settings = newSettings
        EloquenceEngineManager.saveSettings(context, newSettings)
    }

    fun applyVoicePreset(voice: EloquenceVoice, keepMultipliers: Boolean = true, customEnabled: Boolean = settings.useCustomParams) {
        EloquenceEngineManager.savePreferredVoiceForLanguage(context, voice)
        updateSettings(
            settings.copy(
                selectedVoiceId = voice.id,
                useCustomParams = customEnabled,
                rateScale = if (keepMultipliers) settings.rateScale else 1.0f,
                pitchScale = if (keepMultipliers) settings.pitchScale else 1.0f,
                speed = voice.speed.coerceIn(0, 100),
                pitch = voice.pitch.coerceIn(0, 100),
                pitchFluctuation = voice.pitchFluctuation.coerceIn(0, 100),
                headSize = voice.headSize.coerceIn(0, 100),
                roughness = voice.roughness.coerceIn(0, 100),
                breathiness = voice.breathiness.coerceIn(0, 100),
                volume = voice.volume.coerceIn(0, 100)
            )
        )
    }

    fun speakPreview() {
        val voice = selectedVoice ?: return
        if (sampleText.isBlank()) return
        stopPlayback.set(false)
        isSpeaking = true
        scope.launch(Dispatchers.IO) {
            val pcmOut = java.io.ByteArrayOutputStream()
            EloquenceEngineManager.synthesize(
                context = context,
                text = sampleText,
                voice = voice,
                settings = settings
            ) { pcm, byteCount ->
                if (stopPlayback.get()) return@synthesize false
                pcmOut.write(pcm, 0, byteCount)
                !stopPlayback.get()
            }
            val audioBytes = pcmOut.toByteArray()
            if (audioBytes.isEmpty() || stopPlayback.get()) {
                withContext(Dispatchers.Main) { isSpeaking = false }
                return@launch
            }

            val sr = EloquenceEngineManager.SAMPLE_RATE_HZ
            val minBuf = AudioTrack.getMinBufferSize(
                sr,
                AudioFormat.CHANNEL_OUT_MONO,
                AudioFormat.ENCODING_PCM_16BIT
            ).coerceAtLeast(8192)
            val track = AudioTrack.Builder()
                .setAudioAttributes(
                    AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_ASSISTANCE_ACCESSIBILITY)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                        .build()
                )
                .setAudioFormat(
                    AudioFormat.Builder()
                        .setSampleRate(sr)
                        .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                        .setChannelMask(AudioFormat.CHANNEL_OUT_MONO)
                        .build()
                )
                .setBufferSizeInBytes(minBuf)
                .setTransferMode(AudioTrack.MODE_STREAM)
                .build()

            try {
                track.play()
                var offset = 0
                while (offset < audioBytes.size && !stopPlayback.get()) {
                    val chunk = minOf(4096, audioBytes.size - offset)
                    val written = track.write(audioBytes, offset, chunk)
                    if (written <= 0) break
                    offset += written
                }
                if (!stopPlayback.get()) {
                    track.stop()
                } else {
                    track.pause()
                    track.flush()
                }
            } finally {
                track.release()
                withContext(Dispatchers.Main) {
                    isSpeaking = false
                }
            }
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(title = { Text("Eloquence 3.3 TTS") })
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(16.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp)) {
                    Text(statusText, style = MaterialTheme.typography.titleSmall)
                    Spacer(Modifier.height(8.dp))
                    OutlinedButton(
                        onClick = {
                            try {
                                context.startActivity(Intent("com.android.settings.TTS_SETTINGS"))
                            } catch (_: Exception) {
                                Toast.makeText(context, "Open Settings -> Accessibility -> Text-to-speech", Toast.LENGTH_LONG).show()
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Open Android TTS Settings")
                    }
                }
            }

            // Voice Picker
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Voice Selection", style = MaterialTheme.typography.titleMedium)

                    val languages = voices.map { it.bcp47 to it.langName }.distinct()
                    val currentBcp47 = selectedVoice?.bcp47 ?: "de-DE"
                    var langExpanded by remember { mutableStateOf(false) }
                    var voiceExpanded by remember { mutableStateOf(false) }

                    Box {
                        OutlinedButton(
                            onClick = { langExpanded = true },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("Language: ${selectedVoice?.langName ?: "None"} ($currentBcp47)")
                        }
                        DropdownMenu(expanded = langExpanded, onDismissRequest = { langExpanded = false }) {
                            languages.forEach { (bcp, name) ->
                                DropdownMenuItem(
                                    text = { Text("$name ($bcp)") },
                                    onClick = {
                                        langExpanded = false
                                        val firstInLang = voices.firstOrNull { it.bcp47 == bcp }
                                        if (firstInLang != null) {
                                            applyVoicePreset(firstInLang)
                                        }
                                    }
                                )
                            }
                        }
                    }

                    val voicesInLang = voices.filter { it.bcp47 == currentBcp47 }
                    Box {
                        OutlinedButton(
                            onClick = { voiceExpanded = true },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("Voice: ${selectedVoice?.voiceName ?: "None"}")
                        }
                        DropdownMenu(expanded = voiceExpanded, onDismissRequest = { voiceExpanded = false }) {
                            voicesInLang.forEach { v ->
                                DropdownMenuItem(
                                    text = { Text("${v.voiceIndex}. ${v.voiceName}") },
                                    onClick = {
                                        voiceExpanded = false
                                        applyVoicePreset(v)
                                    }
                                )
                            }
                        }
                    }
                }
            }

            // Test Synthesis
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Test Speech", style = MaterialTheme.typography.titleMedium)
                    OutlinedTextField(
                        value = sampleText,
                        onValueChange = { sampleText = it },
                        label = { Text("Text to speak") },
                        modifier = Modifier.fillMaxWidth(),
                        minLines = 2
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Button(
                            onClick = { speakPreview() },
                            enabled = !isSpeaking && selectedVoice != null,
                            modifier = Modifier.weight(1f)
                        ) {
                            Text(if (isSpeaking) "Speaking..." else "Speak")
                        }
                        OutlinedButton(
                            onClick = {
                                stopPlayback.set(true)
                                EloquenceEngineManager.stop()
                            },
                            enabled = isSpeaking,
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Stop")
                        }
                    }
                }
            }

            // Speech Parameters
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text("Voice Parameters", style = MaterialTheme.typography.titleMedium)
                        OutlinedButton(
                            onClick = {
                                val v = selectedVoice
                                if (v != null) {
                                    applyVoicePreset(v, keepMultipliers = false, customEnabled = false)
                                } else {
                                    updateSettings(EloquenceSettings(selectedVoiceId = settings.selectedVoiceId))
                                }
                            }
                        ) {
                            Text("Reset")
                        }
                    }

                    val clampedRate = settings.rateScale.coerceIn(0.5f, 2.5f)
                    Text("Rate Multiplier: ${(clampedRate * 100).roundToInt()}%")
                    Slider(
                        value = clampedRate,
                        onValueChange = { raw ->
                            val snapped = (raw * 10f).roundToInt() / 10f
                            updateSettings(settings.copy(rateScale = snapped.coerceIn(0.5f, 2.5f)))
                        },
                        valueRange = 0.5f..2.5f,
                        steps = 19
                    )

                    val clampedPitch = settings.pitchScale.coerceIn(0.5f, 1.5f)
                    Text("Pitch Multiplier: ${(clampedPitch * 100).roundToInt()}%")
                    Slider(
                        value = clampedPitch,
                        onValueChange = { raw ->
                            val snapped = (raw * 20f).roundToInt() / 20f
                            updateSettings(settings.copy(pitchScale = snapped.coerceIn(0.5f, 1.5f)))
                        },
                        valueRange = 0.5f..1.5f,
                        steps = 19
                    )

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text("Custom ECI Voice Parameters")
                        Switch(
                            checked = settings.useCustomParams,
                            onCheckedChange = { enabled ->
                                val v = selectedVoice
                                if (enabled && v != null) {
                                    applyVoicePreset(v, keepMultipliers = true, customEnabled = true)
                                } else {
                                    updateSettings(settings.copy(useCustomParams = enabled))
                                }
                            }
                        )
                    }

                    if (settings.useCustomParams) {
                        Text("ECI Speed: ${settings.speed}")
                        Slider(
                            value = settings.speed.toFloat().coerceIn(0f, 100f),
                            onValueChange = { updateSettings(settings.copy(speed = (it / 5f).roundToInt() * 5)) },
                            valueRange = 0f..100f,
                            steps = 19
                        )
                        Text("Pitch Baseline: ${settings.pitch}")
                        Slider(
                            value = settings.pitch.toFloat().coerceIn(0f, 100f),
                            onValueChange = { updateSettings(settings.copy(pitch = (it / 5f).roundToInt() * 5)) },
                            valueRange = 0f..100f,
                            steps = 19
                        )
                        Text("Pitch Fluctuation: ${settings.pitchFluctuation}")
                        Slider(
                            value = settings.pitchFluctuation.toFloat().coerceIn(0f, 100f),
                            onValueChange = { updateSettings(settings.copy(pitchFluctuation = (it / 5f).roundToInt() * 5)) },
                            valueRange = 0f..100f,
                            steps = 19
                        )
                        Text("Head Size: ${settings.headSize}")
                        Slider(
                            value = settings.headSize.toFloat().coerceIn(0f, 100f),
                            onValueChange = { updateSettings(settings.copy(headSize = (it / 5f).roundToInt() * 5)) },
                            valueRange = 0f..100f,
                            steps = 19
                        )
                        Text("Roughness: ${settings.roughness}")
                        Slider(
                            value = settings.roughness.toFloat().coerceIn(0f, 100f),
                            onValueChange = { updateSettings(settings.copy(roughness = (it / 5f).roundToInt() * 5)) },
                            valueRange = 0f..100f,
                            steps = 19
                        )
                        Text("Breathiness: ${settings.breathiness}")
                        Slider(
                            value = settings.breathiness.toFloat().coerceIn(0f, 100f),
                            onValueChange = { updateSettings(settings.copy(breathiness = (it / 5f).roundToInt() * 5)) },
                            valueRange = 0f..100f,
                            steps = 19
                        )
                    }
                }
            }
        }
    }
}
