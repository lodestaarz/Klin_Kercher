package com.example.klin_kercher.core;

/** Gravidade de um sinal encontrado. O peso entra na soma que decide o veredito. */
public enum Severity {
    INFO(0, "Informação"),
    BAIXO(1, "Atenção"),
    MEDIO(3, "Suspeito"),
    ALTO(6, "Perigoso"),
    CRITICO(10, "Ameaça conhecida");

    private final int weight;
    private final String label;

    Severity(int weight, String label) {
        this.weight = weight;
        this.label = label;
    }

    public int getWeight() {
        return weight;
    }

    public String getLabel() {
        return label;
    }
}
