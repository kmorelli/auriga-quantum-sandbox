package br.auriga.quantum.sandbox;

import java.util.Base64;

public class PEMUtils {

    /**
     * Transforma um texto no formato PEM para um bytearray; Elimina os cabeçalhos e rodapés, 
     * remove quebras de linha e decodifica a parte base64
     * @param pem
     * @return
     */
    public static byte[] parsePEM(String pem) {
        pem = pem.replaceAll("-----BEGIN (.*)-----", "");
        pem = pem.replaceAll("-----END (.*)-----", "");
        pem = pem.replaceAll("\\s", "");
        return Base64.getDecoder().decode(pem);
    }

}
