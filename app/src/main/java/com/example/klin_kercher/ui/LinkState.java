package com.example.klin_kercher.ui;

import com.example.klin_kercher.core.url.UrlAnalysis;

import java.util.Collections;
import java.util.List;

/**
 * Estado da tela "Links". O objeto nunca muda: cada alteração cria uma cópia
 * (métodos {@code with…}), e a tela é redesenhada a partir da cópia nova.
 */
public final class LinkState {

    private final String input;
    private final boolean running;
    private final List<UrlAnalysis> results;
    private final boolean nothingFound;

    /** Estado inicial: campo vazio e nenhum resultado. */
    public LinkState() {
        this("", false, Collections.<UrlAnalysis>emptyList(), false);
    }

    private LinkState(String input, boolean running, List<UrlAnalysis> results, boolean nothingFound) {
        this.input = input;
        this.running = running;
        this.results = results;
        this.nothingFound = nothingFound;
    }

    /** Texto digitado ou colado no campo. */
    public String getInput() {
        return input;
    }

    /** Há uma análise em andamento. */
    public boolean isRunning() {
        return running;
    }

    public List<UrlAnalysis> getResults() {
        return results;
    }

    /** O texto analisado não tinha nenhum endereço reconhecível. */
    public boolean isNothingFound() {
        return nothingFound;
    }

    /** O usuário mudou o texto: o aviso de "nada encontrado" deixa de valer. */
    public LinkState withInput(String newInput) {
        return new LinkState(newInput, running, results, false);
    }

    public LinkState analyzing() {
        return new LinkState(input, true, results, false);
    }

    public LinkState finished(List<UrlAnalysis> newResults) {
        return new LinkState(input, false, newResults, newResults.isEmpty());
    }
}
