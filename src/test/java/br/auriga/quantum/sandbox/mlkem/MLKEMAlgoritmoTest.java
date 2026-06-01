package br.auriga.quantum.sandbox.mlkem;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Security;
import java.util.HexFormat;

import javax.crypto.SecretKey;

import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

public class MLKEMAlgoritmoTest {

    private static final String OPENSSL_FOLDER = "openssl";

    @BeforeAll
    public static void beforeAll() {
        System.out.println("Iniciando testes do algoritmo ML-KEM...");
        Security.addProvider(new BouncyCastlePQCProvider());
    }

    @Test
    public void testaGeracaoDeChaves() throws Exception {
        MLKEMKey mlkem = new MLKEMKey(MLKEMTipo.ML_KEM_512);

        System.out.println("Algoritmo: " + mlkem.getAlgoritmo());
        System.out.println("Chave: " + mlkem.getPrivateKey().getAlgorithm());
        System.out.println("Tipo de Chave: " + mlkem.getPrivateKey().getFormat());
        System.out.println("Chave Pública: " + mlkem.getPublicKeyEncoded());
    }

    @Test
    public void testaImportacaoOpenSSL() throws Exception {

        Path opensslPath = Path.of(OPENSSL_FOLDER).resolve("ml-kem-512-key.pem");
        assertTrue(Files.exists(opensslPath),
                "Arquivo de chave PEM do OpenSSL deve existir: " + opensslPath.toString());

        String content = Files.readString(opensslPath, StandardCharsets.UTF_8);
        assertFalse(content.isBlank(),
                "Conteúdo do arquivo PEM do OpenSSL não deve estar em branco: " + opensslPath.toString());

        /* Testa a importação da chave PEM do OpenSSL */
        MLKEMKey mlkemImportado = new MLKEMKey(content);
        System.out.println("Algoritmo: " + mlkemImportado.getAlgoritmo());
        System.out.println("Chave: " + mlkemImportado.getPrivateKey().getAlgorithm());
        System.out.println("Tipo de Chave: " + mlkemImportado.getPrivateKey().getFormat());
        System.out.println("Chave Pública Importada: " + mlkemImportado.getPublicKeyEncoded());
    }

    @Test
    public void testaEncapsulamentoEDecapsulamento() throws Exception {
        final MLKEMKey mlkemKey = new MLKEMKey(MLKEMTipo.ML_KEM_512);
        final String publicKey = mlkemKey.getPublicKeyEncoded();

        /* Encapsulamento */
        MLKEMEncapsulationResult encapsulationResult = new MLKEMEncapsulator(publicKey).encapsulate();
        System.out.println("Tipo: " + encapsulationResult.tipo());
        System.out.println("Shared Secret: " + HexFormat.of()
                .formatHex(encapsulationResult.sharedSecret().getEncoded()));
        System.out.println("Encapsulated Key: " + HexFormat.of()
                .formatHex(encapsulationResult.encapsulatedKey()));

        /* Decapsulamento */
        byte[] encapsulatedKey = encapsulationResult.encapsulatedKey();
        SecretKey sharedKeyDecap = mlkemKey.decapsulate(encapsulatedKey);
        System.out.println("Shared Secret Decapsulado: " + HexFormat.of()
                .formatHex(sharedKeyDecap.getEncoded()));

        /* Verifica se o shared secret do encapsulamento é igual ao do decapsulamento */
        assertEquals(encapsulationResult.sharedSecret(), sharedKeyDecap,
                "Shared secret do encapsulamento deve ser igual ao do decapsulamento");
    }

}
