package br.auriga.quantum.sandbox.mlkem;

import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;

import javax.crypto.DecapsulateException;
import javax.crypto.KEM;
import javax.crypto.SecretKey;

import org.bouncycastle.pqc.jcajce.interfaces.MLKEMPrivateKey;

import br.auriga.quantum.sandbox.PEMUtils;
import br.auriga.quantum.sandbox.PostQuantumKey;

public class MLKEMKey implements PostQuantumKey {

    private final MLKEMTipo tipo;

    private final PrivateKey privateKey;
    private final PublicKey publicKey;

    private final String publicKeyEncoded;

    private final KEM kemReceiver;

    /**
     * Construtor para criar uma instância do algoritmo ML-KEM
     * A partir de uma chave aleatoria gerada com o tipo especificado
     * 
     * @param tipo
     * @throws NoSuchAlgorithmException
     * @throws InvalidAlgorithmParameterException
     * @throws NoSuchProviderException
     */
    public MLKEMKey(MLKEMTipo tipo) throws NoSuchAlgorithmException,
            InvalidAlgorithmParameterException, NoSuchProviderException {

        this.tipo = tipo;

        /* Gerador de chaves MLKEM */
        final KeyPairGenerator keyGen = KeyPairGenerator.getInstance("ML-KEM", "BCPQC");
        keyGen.initialize(tipo.getParamSpec(), new SecureRandom());

        /* Geracao aleatoria de chaves */
        final KeyPair keyPair = keyGen.generateKeyPair();
        
        /* Entrega uma chave privada da forma expandida, sem seed */
        MLKEMPrivateKey mlkemPrivKey = ((MLKEMPrivateKey) keyPair.getPrivate()).getPrivateKey(false);
        this.privateKey = mlkemPrivKey;
        
        /* Chave publica */
        this.publicKey = keyPair.getPublic();
        this.publicKeyEncoded = Base64.getEncoder().encodeToString(this.publicKey.getEncoded());

        /* Instancia do KEM para o receptor */
        this.kemReceiver = KEM.getInstance("ML-KEM");

    }

    /**
     * Construtor para criar uma instância do algoritmo ML-KEM a partitir de
     * uma chave privada importada
     * 
     * @param importedKey
     * @throws NoSuchAlgorithmException
     * @throws NoSuchProviderException
     * @throws InvalidKeySpecException
     */
    public MLKEMKey(final String importedKey) throws NoSuchAlgorithmException,
            NoSuchProviderException, InvalidKeySpecException {

        /* Reconstrucao das chaves a partir da versao encoded */
        final KeyFactory kf = KeyFactory.getInstance("ML-KEM", "BCPQC");
        final PKCS8EncodedKeySpec pkcs8Spec = new PKCS8EncodedKeySpec(PEMUtils.parsePEM(importedKey));

        PrivateKey importedPrivateKey = kf.generatePrivate(pkcs8Spec);

        if (importedPrivateKey instanceof MLKEMPrivateKey privMLKEMKey) {
            this.tipo = MLKEMTipo.fromString(privMLKEMKey.getAlgorithm());
            this.privateKey = privMLKEMKey.getPrivateKey(false);
            this.publicKey = privMLKEMKey.getPublicKey();
            /* Versao encoded para exportaçao */
            this.publicKeyEncoded = Base64.getEncoder().encodeToString(this.publicKey.getEncoded());
        } else {
            throw new IllegalArgumentException("Chave privada importada não é do tipo ML-KEM");
        }

        /* Instancia do KEM para o receptor */
        this.kemReceiver = KEM.getInstance("ML-KEM");

    }

    @Override
    public String getAlgoritmo() {
        return tipo.name();
    }

    public PrivateKey getPrivateKey() {
        return privateKey;
    }

    public PublicKey getPublicKey() {
        return publicKey;
    }

    public String getPublicKeyEncoded() {
        return publicKeyEncoded;
    }

    public SecretKey decapsulate(byte[] encapsulation) throws InvalidKeyException,
            DecapsulateException, InvalidAlgorithmParameterException {
        return kemReceiver.newDecapsulator(privateKey).decapsulate(encapsulation);
    }

}
