package com.example.klin_kercher.core;

/** Resultado de uma consulta à base local de ameaças. */
public final class ThreatMatch {

    public enum Kind { DOMAIN, URL, HASH }

    private final Kind kind;
    private final String value;
    private final String label;
    private final String source;

    /**
     * @param value o valor que bateu (domínio, endereço ou hash)
     * @param label nome da ameaça, quando a lista informa (ex.: família do malware); pode ser null
     * @param source de onde veio o registro (ex.: "MalwareBazaar", "importado"); pode ser null
     */
    public ThreatMatch(Kind kind, String value, String label, String source) {
        this.kind = kind;
        this.value = value;
        this.label = label;
        this.source = source;
    }

    public Kind getKind() {
        return kind;
    }

    public String getValue() {
        return value;
    }

    /** Pode ser null. */
    public String getLabel() {
        return label;
    }

    /** Pode ser null. */
    public String getSource() {
        return source;
    }
}
