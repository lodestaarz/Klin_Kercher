package com.example.klin_kercher.core.url;

import com.example.klin_kercher.core.Finding;
import com.example.klin_kercher.core.Verdict;

import java.util.List;

/** Resultado da análise de um link. */
public final class UrlAnalysis {

    private final String input;
    private final ParsedUrl parsed;
    private final List<Finding> findings;
    private final Verdict verdict;
    private final String officialBrand;
    private final UrlAnalysis redirect;

    UrlAnalysis(String input, ParsedUrl parsed, List<Finding> findings, Verdict verdict,
                String officialBrand, UrlAnalysis redirect) {
        this.input = input;
        this.parsed = parsed;
        this.findings = findings;
        this.verdict = verdict;
        this.officialBrand = officialBrand;
        this.redirect = redirect;
    }

    /** O texto analisado. */
    public String getInput() {
        return input;
    }

    /** O endereço separado em partes; null quando o texto não pôde ser lido como endereço. */
    public ParsedUrl getParsed() {
        return parsed;
    }

    /** Sinais encontrados, do mais grave ao menos grave. */
    public List<Finding> getFindings() {
        return findings;
    }

    /** Veredito final, já considerando o destino de um redirecionamento. */
    public Verdict getVerdict() {
        return verdict;
    }

    /** Nome da marca, quando o endereço é oficial dela; senão, null. */
    public String getOfficialBrand() {
        return officialBrand;
    }

    /** Análise do site de destino, quando o link redireciona (google.com/url?q=…); senão, null. */
    public UrlAnalysis getRedirect() {
        return redirect;
    }

    /** false quando o texto não pôde ser lido como endereço. */
    public boolean isRecognized() {
        return parsed != null || !findings.isEmpty();
    }
}
