package com.example.klin_kercher.ui;

import com.example.klin_kercher.data.ThreatDatabase;

/**
 * Estado da tela "Base local". O objeto nunca muda: cada alteração cria uma cópia
 * (métodos {@code with…}), e a tela é redesenhada a partir da cópia nova.
 */
public final class BaseState {

    private final boolean loading;
    private final ThreatDatabase.Stats stats;
    private final boolean busy;
    private final String message;

    /** Estado inicial: a base embutida ainda está sendo carregada. */
    public BaseState() {
        this(true, null, false, null);
    }

    private BaseState(boolean loading, ThreatDatabase.Stats stats, boolean busy, String message) {
        this.loading = loading;
        this.stats = stats;
        this.busy = busy;
        this.message = message;
    }

    /** A base ainda não foi lida pela primeira vez. */
    public boolean isLoading() {
        return loading;
    }

    /** Contagem de itens; null enquanto carrega ou se a leitura falhar. */
    public ThreatDatabase.Stats getStats() {
        return stats;
    }

    /** Há uma importação ou manutenção em andamento. */
    public boolean isBusy() {
        return busy;
    }

    /** Aviso a mostrar (resultado de uma importação, erro…); null se não houver. */
    public String getMessage() {
        return message;
    }

    /** Uma operação começou: mostra a barra de progresso e esconde o aviso anterior. */
    public BaseState working() {
        return new BaseState(loading, stats, true, null);
    }

    /** Uma operação terminou. Se {@code newMessage} for null, o aviso atual é mantido. */
    public BaseState ready(ThreatDatabase.Stats newStats, String newMessage) {
        return new BaseState(false, newStats, false, newMessage != null ? newMessage : message);
    }

    public BaseState withoutMessage() {
        return new BaseState(loading, stats, busy, null);
    }
}
