package com.example.klin_kercher.core;

import java.util.List;

/** Conclusão da análise, mostrada na faixa colorida: verde, amarelo ou vermelho. */
public enum Verdict {
    SEM_SINAIS(
            "Nenhum sinal de risco",
            "Não encontramos sinais de golpe. A análise é feita no aparelho e não garante 100% de segurança."),
    SUSPEITO(
            "Suspeito",
            "Há sinais comuns em golpes. Só continue se tiver certeza de onde isso veio."),
    PERIGOSO(
            "Perigoso",
            "Fortes sinais de golpe ou ameaça conhecida. Não abra, não instale e não informe dados.");

    private final String label;
    private final String summary;

    Verdict(String label, String summary) {
        this.label = label;
        this.summary = summary;
    }

    public String getLabel() {
        return label;
    }

    public String getSummary() {
        return summary;
    }

    /**
     * Decide o veredito: um único sinal ALTO ou CRÍTICO já é perigoso;
     * senão, vale a soma dos pesos dos sinais.
     */
    public static Verdict from(List<Finding> findings) {
        int score = 0;
        boolean hasMedium = false;
        for (Finding f : findings) {
            Severity s = f.getSeverity();
            if (s.compareTo(Severity.ALTO) >= 0) return PERIGOSO;
            if (s == Severity.MEDIO) hasMedium = true;
            score += s.getWeight();
        }
        if (score >= 9) return PERIGOSO;
        if (score >= 2 || hasMedium) return SUSPEITO;
        return SEM_SINAIS;
    }

    /** O mais grave entre dois vereditos. */
    public static Verdict worst(Verdict a, Verdict b) {
        return a.ordinal() >= b.ordinal() ? a : b;
    }
}
