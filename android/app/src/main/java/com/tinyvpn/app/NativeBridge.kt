package com.tinyvpn.app

object NativeBridge {
    init {
        System.loadLibrary("tinyvpn")
    }

    external fun startHost(): Boolean
    external fun submitAnswer(answer: String): Boolean
    external fun pollEvents(): String
    external fun stopHost()
}
