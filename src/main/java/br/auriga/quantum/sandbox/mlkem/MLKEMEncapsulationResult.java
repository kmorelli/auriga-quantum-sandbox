package br.auriga.quantum.sandbox.mlkem;

import javax.crypto.SecretKey;

public record MLKEMEncapsulationResult(
        MLKEMTipo tipo,
        SecretKey sharedSecret,
        byte[] encapsulatedKey) {
}
