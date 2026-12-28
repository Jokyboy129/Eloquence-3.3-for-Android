package com.jakob.eloquence33

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.speech.tts.TextToSpeech
import com.jakob.eloquence33.engine.EloquenceEngineManager

class GetSampleText : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val lang = EloquenceEngineManager.normalizeLang(intent?.getStringExtra("language"))
        val sample = when (lang) {
            "de" -> "Dies ist ein Beispiel für die Sprachausgabe mit Eloquence drei Punkt drei."
            "es" -> "Esto es un ejemplo de síntesis de voz en español con Eloquence."
            "fr" -> "Ceci est un exemple de synthèse vocale en français avec Eloquence."
            "it" -> "Questo è un esempio di sintesi vocale in italiano con Eloquence."
            "pt" -> "Este é um exemplo de síntese de voz em português com Eloquence."
            else -> "This is an example of speech synthesis using Eloquence version three point three."
        }
        val result = Intent().apply {
            putExtra(TextToSpeech.Engine.EXTRA_SAMPLE_TEXT, sample)
        }
        setResult(TextToSpeech.LANG_AVAILABLE, result)
        finish()
    }
}
