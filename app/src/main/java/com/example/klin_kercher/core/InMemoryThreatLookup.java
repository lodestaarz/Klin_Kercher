package com.example.klin_kercher.core;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Base em memória, usada nos testes e quando um analisador é criado sem base.
 * Em cada mapa, a chave é o item bloqueado e o valor é o nome da ameaça (pode ser null).
 */
public final class InMemoryThreatLookup implements ThreatLookup {

    /** Base vazia: nenhuma consulta encontra nada. */
    public static final InMemoryThreatLookup EMPTY = new InMemoryThreatLookup(null, null, null);

    private final Map<String, String> domains = new HashMap<>();
    private final Map<String, String> urls = new HashMap<>();
    private final Map<String, String> hashes = new HashMap<>();
    private final String source;

    public InMemoryThreatLookup(Map<String, String> domains, Map<String, String> urls, Map<String, String> hashes) {
        this(domains, urls, hashes, "lista local");
    }

    /** Qualquer um dos mapas pode ser null (vazio). */
    public InMemoryThreatLookup(Map<String, String> domains, Map<String, String> urls, Map<String, String> hashes,
                                String source) {
        for (Map.Entry<String, String> e : orEmpty(domains).entrySet()) {
            this.domains.put(Strings.lower(e.getKey()), e.getValue());
        }
        this.urls.putAll(orEmpty(urls));
        for (Map.Entry<String, String> e : orEmpty(hashes).entrySet()) {
            this.hashes.put(Strings.lower(e.getKey()), e.getValue());
        }
        this.source = source;
    }

    private static Map<String, String> orEmpty(Map<String, String> map) {
        return map == null ? Collections.<String, String>emptyMap() : map;
    }

    @Override
    public ThreatMatch matchDomain(List<String> hosts) {
        for (String h : hosts) {
            if (domains.containsKey(h)) return new ThreatMatch(ThreatMatch.Kind.DOMAIN, h, domains.get(h), source);
        }
        return null;
    }

    @Override
    public ThreatMatch matchUrl(List<String> urlKeys) {
        for (String k : urlKeys) {
            if (urls.containsKey(k)) return new ThreatMatch(ThreatMatch.Kind.URL, k, urls.get(k), source);
        }
        return null;
    }

    @Override
    public ThreatMatch matchHash(FileHashes h) {
        for (String value : Arrays.asList(h.getSha256(), h.getSha1(), h.getMd5())) {
            if (hashes.containsKey(value)) return new ThreatMatch(ThreatMatch.Kind.HASH, value, hashes.get(value), source);
        }
        return null;
    }
}
