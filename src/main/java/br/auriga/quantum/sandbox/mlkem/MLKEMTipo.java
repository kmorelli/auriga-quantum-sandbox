package br.auriga.quantum.sandbox.mlkem;

import org.bouncycastle.pqc.jcajce.spec.MLKEMParameterSpec;

/**
     * Enum interno para representar os tipos de
     * ML-KEM disponíveis
     * 
     * @return
     */
    public enum MLKEMTipo {
        ML_KEM_512(MLKEMParameterSpec.ml_kem_512),
        ML_KEM_768(MLKEMParameterSpec.ml_kem_768),
        ML_KEM_1024(MLKEMParameterSpec.ml_kem_1024);

        private final MLKEMParameterSpec paramSpec;

        private MLKEMTipo(MLKEMParameterSpec paramSpec) {
            this.paramSpec = paramSpec;
        }

        public MLKEMParameterSpec getParamSpec() {
            return this.paramSpec;
        }

        public static MLKEMTipo fromString(String name) {
            for (MLKEMTipo tipo : MLKEMTipo.values()) {
                final String tipoString = tipo.getParamSpec().getName();
                if (tipoString.equalsIgnoreCase(name)) {
                    return tipo;
                }
            }
            throw new IllegalArgumentException("Tipo de ML-KEM desconhecido: " + name);
        }
    }
