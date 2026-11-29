package com.example.klin_kercher.core.importer;

/**
 * Um registro lido de uma lista de ameaças: um hash, um domínio ou um endereço.
 * Em que grupo ele entra é decidido por onde está guardado no {@link ImportResult}.
 */
public final class ThreatEntry {

    private final String value;
    private final String label;

    /**
     * @param value o hash, o domínio ou a chave do endereço
     * @param label nome da ameaça, quando a lista informa; pode ser null
     */
    public ThreatEntry(String value, String label) {
        this.value = value;
        this.label = label;
    }

    public String getValue() {
        return value;
    }

    /** Pode ser null. */
    public String getLabel() {
        return label;
    }
}
