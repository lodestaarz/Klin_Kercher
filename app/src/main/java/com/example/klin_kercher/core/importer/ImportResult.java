package com.example.klin_kercher.core.importer;

import java.util.Collections;
import java.util.List;

/** O que foi aproveitado de uma lista de ameaças. */
public final class ImportResult {

    private final List<ThreatEntry> hashes;
    private final List<ThreatEntry> domains;
    private final List<ThreatEntry> urls;
    private final int skippedLines;

    public ImportResult(List<ThreatEntry> hashes, List<ThreatEntry> domains, List<ThreatEntry> urls, int skippedLines) {
        this.hashes = Collections.unmodifiableList(hashes);
        this.domains = Collections.unmodifiableList(domains);
        this.urls = Collections.unmodifiableList(urls);
        this.skippedLines = skippedLines;
    }

    public List<ThreatEntry> getHashes() {
        return hashes;
    }

    public List<ThreatEntry> getDomains() {
        return domains;
    }

    /** Endereços completos, na forma das chaves de {@code ParsedUrl.lookupKeys()}. */
    public List<ThreatEntry> getUrls() {
        return urls;
    }

    /** Linhas com conteúdo que não puderam ser aproveitadas. */
    public int getSkippedLines() {
        return skippedLines;
    }

    public int getTotal() {
        return hashes.size() + domains.size() + urls.size();
    }
}
