package com.jakob.eloquence33

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.speech.tts.TextToSpeech
import com.jakob.eloquence33.engine.EloquenceEngineManager

class CheckVoiceData : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val voices = EloquenceEngineManager.getVoices(applicationContext)
        val available = ArrayList(
            voices.map { v ->
                val loc = v.locale
                if (loc.country.isNotEmpty()) "${loc.isO3Language}-${loc.isO3Country}" else loc.isO3Language
            }.distinct()
        )
        val data = Intent().apply {
            putStringArrayListExtra(TextToSpeech.Engine.EXTRA_AVAILABLE_VOICES, available)
            putStringArrayListExtra(TextToSpeech.Engine.EXTRA_UNAVAILABLE_VOICES, ArrayList())
        }
        setResult(TextToSpeech.Engine.CHECK_VOICE_DATA_PASS, data)
        finish()
    }
}
