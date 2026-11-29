package com.example.klin_kercher.core;

import java.util.List;

/**
 * Consulta à base local. A implementação real (SQLite) fica em data/ThreatDatabase.java;
 * os testes usam {@link InMemoryThreatLookup}.
 *
 * Todos os métodos devolvem null quando nada é encontrado.
 */
public interface ThreatLookup {

    /** @param hosts o host analisado e seus domínios-pai, do mais específico ao mais geral. */
    ThreatMatch matchDomain(List<String> hosts);

    /** @param urlKeys chaves geradas por {@link com.example.klin_kercher.core.url.ParsedUrl#lookupKeys()}. */
    ThreatMatch matchUrl(List<String> urlKeys);

    ThreatMatch matchHash(FileHashes hashes);
}
