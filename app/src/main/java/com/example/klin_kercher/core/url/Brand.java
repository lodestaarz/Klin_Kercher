package com.example.klin_kercher.core.url;

import com.example.klin_kercher.core.Strings;

import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Marca frequentemente imitada em golpes. Para criar uma, use {@link #named}:
 *
 * <pre>
 * Brand.named("Amazon", "amazon.com.br", "amazon.com")
 *         .keywords("amazon").typos("amazon").excludes("amazonas").global().build()
 * </pre>
 */
public final class Brand {

    private final String name;
    private final List<String> officialDomains;
    private final List<String> keywords;
    private final List<String> tokens;
    private final List<String> typoTargets;
    private final List<String> excludes;
    private final boolean global;
    private final boolean weak;
    /** Rótulo principal de cada domínio oficial ("amazon" em amazon.com.br). */
    private final Set<String> officialLabels;

    private Brand(Builder b) {
        this.name = b.name;
        this.officialDomains = b.officialDomains;
        this.keywords = b.keywords;
        this.tokens = b.tokens;
        this.typoTargets = b.typoTargets;
        this.excludes = b.excludes;
        this.global = b.global;
        this.weak = b.weak;
        Set<String> labels = new HashSet<>();
        for (String domain : officialDomains) labels.add(DomainUtils.mainLabel(domain));
        this.officialLabels = Collections.unmodifiableSet(labels);
    }

    /** @param officialDomains domínios da própria empresa. Subdomínios também contam como oficiais. */
    public static Builder named(String name, String... officialDomains) {
        return new Builder(name, Strings.listOf(officialDomains));
    }

    public String getName() {
        return name;
    }

    public List<String> getOfficialDomains() {
        return officialDomains;
    }

    /** Termos procurados dentro do endereço (como pedaço de palavra). */
    public List<String> getKeywords() {
        return keywords;
    }

    /** Termos curtos, só aceitos como palavra inteira separada por "-" ou "." (ex.: "olx"). */
    public List<String> getTokens() {
        return tokens;
    }

    /** Nomes comparados por semelhança de escrita (nubnak ≈ nubank). */
    public List<String> getTypoTargets() {
        return typoTargets;
    }

    /** Palavras legítimas que contêm a marca (amazonas ≠ amazon). */
    public List<String> getExcludes() {
        return excludes;
    }

    /** Marca internacional: aceita o mesmo nome em domínios de países (google.de, amazon.co.uk). */
    public boolean isGlobal() {
        return global;
    }

    /** A palavra também é comum no português (ex.: "caixa"); sozinha gera alerta menor. */
    public boolean isWeak() {
        return weak;
    }

    /** Rótulos principais dos domínios oficiais. */
    public Set<String> getOfficialLabels() {
        return officialLabels;
    }

    /** Primeiro domínio oficial completo (com ponto), usado nas explicações. */
    public String mainDomain() {
        for (String d : officialDomains) {
            if (d.indexOf('.') >= 0) return d;
        }
        return officialDomains.get(0);
    }

    /** true se o host for um endereço oficial da marca. */
    public boolean isOfficialHost(String host) {
        for (String domain : officialDomains) {
            if (DomainUtils.isSameOrSubdomain(host, domain)) return true;
        }
        if (global) {
            String reg = DomainUtils.registrableDomain(host);
            String label = Strings.substringBefore(reg, '.');
            String suffix = Strings.substringAfter(reg, '.', "");
            return officialLabels.contains(label) && isCountryOrComSuffix(suffix);
        }
        return false;
    }

    private static final Set<String> SECOND_LEVEL = Strings.setOf("com", "co", "org", "net", "ne", "or");

    /** "com", um país ("de", "uk") ou a combinação dos dois ("com.mx", "co.uk"). */
    private static boolean isCountryOrComSuffix(String suffix) {
        if (suffix.equals("com")) return true;
        List<String> parts = Strings.split(suffix, '.');
        if (parts.size() == 1) return parts.get(0).length() == 2;
        return parts.size() == 2 && parts.get(1).length() == 2 && SECOND_LEVEL.contains(parts.get(0));
    }

    /** Monta uma {@link Brand}; só o nome e os domínios oficiais são obrigatórios. */
    public static final class Builder {
        private final String name;
        private final List<String> officialDomains;
        private List<String> keywords = Collections.emptyList();
        private List<String> tokens = Collections.emptyList();
        private List<String> typoTargets = Collections.emptyList();
        private List<String> excludes = Collections.emptyList();
        private boolean global;
        private boolean weak;

        private Builder(String name, List<String> officialDomains) {
            this.name = name;
            this.officialDomains = officialDomains;
        }

        public Builder keywords(String... values) {
            keywords = Strings.listOf(values);
            return this;
        }

        public Builder tokens(String... values) {
            tokens = Strings.listOf(values);
            return this;
        }

        public Builder typos(String... values) {
            typoTargets = Strings.listOf(values);
            return this;
        }

        public Builder excludes(String... values) {
            excludes = Strings.listOf(values);
            return this;
        }

        public Builder global() {
            global = true;
            return this;
        }

        public Builder weak() {
            weak = true;
            return this;
        }

        public Brand build() {
            return new Brand(this);
        }
    }
}
