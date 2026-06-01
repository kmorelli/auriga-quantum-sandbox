# Literatura

## FIPS 203 - Module-Lattice-Based Key-Encapsulation Mechanism Standard

## RFC 9935 - Internet X.509 Public Key Infrastructure - Algorithm Identifiers for the Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM)

# Laboratório usando chaves PosQuanticas

## ML-KEM

### Openssl

Gerar uma chave ML-KEM (512 mas pode ser mudado para 768 ou 1024):

```bash
openssl genpkey -algorithm ML-KEM-512 -provparam ml-kem.retain_seed=no -out ml-kem-512-key.pem
```

Gerar a chave publica:
```bash
openssl pkey -in ml-kem-512-key.pem -pubout -out ml-kem-512-pubkey.pem
```

Encapsulamento:
```bash
openssl pkeyutl -encap -inkey ml-kem-512-pubkey.pem -pubin -out criptograma.bin -secret shared-secret.bin
```

Desencapsulamento:
```bash
openssl pkeyutl -decap -inkey ml-kem-512-key.pem -in criptograma.bin -secret decap_shared_secret.bin
```


## Dilithium

### Openssl

Gerar uma chave de assinatura Dilithium

```bash
openssl genpkey -algorithm ML-DSA-87 -provparam ml-dsa.retain_seed=no -out ml-dsa-87-key.pem
```


## Criar certificado x509 com cadeia somente PQC

```bash
openssl req -x509 -new -noenc -key ml-dsa-87-key.pem -sha512 -days 3650 -config x509PQSRoot.conf -out rootPQCCA.crt
```