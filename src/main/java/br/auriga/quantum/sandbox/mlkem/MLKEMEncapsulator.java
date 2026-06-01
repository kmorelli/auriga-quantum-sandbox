package br.auriga.quantum.sandbox.mlkem;

import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.X509EncodedKeySpec;

import javax.crypto.KEM;

import org.bouncycastle.pqc.jcajce.interfaces.MLKEMPublicKey;

import br.auriga.quantum.sandbox.PEMUtils;

public class MLKEMEncapsulator {

    private final MLKEMTipo tipo;
    private final PublicKey publicKey;
    private final KEM kemSender;

    /**
     * Construtor para criar uma instância do encapsulador ML-KEM a partir de
     * uma chave pública importada
     * 
     * @param publicKeyPEM
     * @throws NoSuchAlgorithmException
     * @throws NoSuchProviderException
     * @throws InvalidKeySpecException
     */
    public MLKEMEncapsulator(final String publicKeyPEM) throws NoSuchAlgorithmException,
            NoSuchProviderException, InvalidKeySpecException {

        final KeyFactory pubKeyFactory = KeyFactory.getInstance("ML-KEM", "BCPQC");
        final X509EncodedKeySpec x509PubKeySpec = new X509EncodedKeySpec(PEMUtils.parsePEM(publicKeyPEM));
        PublicKey importedPublicKey = pubKeyFactory.generatePublic(x509PubKeySpec);

        if (importedPublicKey instanceof MLKEMPublicKey mlkemPublicKey) {
            this.tipo = MLKEMTipo.fromString(mlkemPublicKey.getAlgorithm());
            this.publicKey = mlkemPublicKey;
        } else {
            throw new IllegalArgumentException("Chave pública fornecida não é do tipo ML-KEM");
        }

        this.kemSender = KEM.getInstance("ML-KEM");
    }

    /**
     * Realiza o encapsulamento utilizando a chave pública fornecida no construtor,
     * gerando um segredo compartilhado e a chave encapsulada
     * 
     * @return
     * @throws InvalidAlgorithmParameterException
     * @throws InvalidKeyException
     * @throws Exception
     */
    public MLKEMEncapsulationResult encapsulate() throws InvalidKeyException,
            InvalidAlgorithmParameterException {
        KEM.Encapsulated enc = kemSender.newEncapsulator(publicKey).encapsulate();
        return new MLKEMEncapsulationResult(
                this.tipo,
                enc.key(),
                enc.encapsulation());
    }

}
