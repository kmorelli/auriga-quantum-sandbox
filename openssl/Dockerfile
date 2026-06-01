##########################################################################
################## ATENCAO PARA AS INSTRUCOES ABAIXO  ####################
##########################################################################

## Baixar o openssl 3.5 do site oficial:
## OPENSSL_FILE="openssl-3.5.4" && \
## OPENSSL_URL="https://github.com/openssl/openssl/releases/download/$OPENSSL_FILE" && \
## wget "${OPENSSL_URL}/${OPENSSL_FILE}.tar.gz" && \ 
## wget "${OPENSSL_URL}/${OPENSSL_FILE}.tar.gz.sha256" && \ 
## sha256sum -c "${OPENSSL_FILE}.tar.gz.sha256"

## Para buildar essa imagem, use:
## podman build --network=host -t openssl-3.5 .

## Para rodar a imagem, use:
## podman run --rm -it --volume $PWD:/workspace localhost/openssl-3.5:latest

##########################################################################

FROM alpine:latest

# Atualizar pacotes
RUN apk add --no-cache \
    build-base \
    perl \
    linux-headers \
    bash

# Criar diretório para compilação
WORKDIR /tmp

# Copiar arquivo baixado localmente
COPY openssl-3.5.4.tar.gz /tmp/

# Extrair OpenSSL
RUN tar -xzf openssl-3.5.4.tar.gz

# Compilar e instalar OpenSSL 3.5
RUN cd openssl-3.5.4 && \
    ./Configure --prefix=/usr/local/openssl && \
    make && \
    make install

# Limpar arquivos temporários
RUN rm -rf /tmp/*

# Adicionar OpenSSL ao PATH
ENV PATH=/usr/local/openssl/bin:$PATH
ENV LD_LIBRARY_PATH=/usr/local/openssl/lib64:$LD_LIBRARY_PATH

# Diretório de trabalho
WORKDIR /workspace

# Comando padrão
CMD ["/bin/bash"]
