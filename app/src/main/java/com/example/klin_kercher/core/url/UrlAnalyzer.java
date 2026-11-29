package com.example.klin_kercher.core.url;

import com.example.klin_kercher.core.Finding;
import com.example.klin_kercher.core.InMemoryThreatLookup;
import com.example.klin_kercher.core.Severity;
import com.example.klin_kercher.core.Strings;
import com.example.klin_kercher.core.ThreatLookup;
import com.example.klin_kercher.core.ThreatMatch;
import com.example.klin_kercher.core.Verdict;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/**
 * Analisa links totalmente no aparelho, sem acessar a internet.
 *
 * Verifica: lista local de bloqueio (com subdomínios), imitação de marcas (nome dentro do endereço,
 * erros de digitação, números no lugar de letras, letras de outros alfabetos), truques de endereço
 * (@, IP disfarçado, encurtadores, download de .apk etc.) e redirecionamentos.
 */
public final class UrlAnalyzer {

    /** Quantos redirecionamentos encadeados são seguidos (link → destino → destino…). */
    public static final int MAX_REDIRECT_DEPTH = 3;

    public static final Set<String> SHORTENERS = Strings.setOf(
            "bit.ly", "bitly.com", "tinyurl.com", "t.co", "goo.gl", "is.gd", "v.gd", "ow.ly", "buff.ly",
            "cutt.ly", "rebrand.ly", "shorturl.at", "encurtador.com.br", "encurta.net", "tiny.cc", "rb.gy",
            "s.id", "t.ly", "bit.do", "tiny.one", "short.io", "shorte.st", "adf.ly", "ouo.io", "u.to",
            "x.co", "lnkd.in", "surl.li", "shre.ink", "abre.ai", "encr.pw", "qrco.de", "l.ead.me",
            "chilp.it", "clck.ru", "soo.gd", "tr.im", "urlz.fr", "linkr.bio", "1url.com.br", "migre.me");

    public static final List<String> EXECUTABLE_EXTENSIONS = Strings.listOf(
            "apk", "xapk", "apks", "aab", "exe", "scr", "msi", "bat", "cmd", "pif", "vbs", "vbe",
            "jse", "wsf", "hta", "jar", "ps1", "lnk", "dll", "cpl", "msix", "appx", "dmg", "pkg");

    public static final List<String> ARCHIVE_EXTENSIONS =
            Strings.listOf("zip", "rar", "7z", "iso", "img", "cab", "gz", "tar", "arj", "ace");

    public static final Set<String> FREE_TLDS = Strings.setOf("tk", "ml", "ga", "cf", "gq");

    /** Palavras reais parecidas com marcas, que não devem ser tratadas como erro de digitação. */
    public static final Set<String> TYPO_SKIP = Strings.setOf(
            "shoppe", "paypay", "telegraf", "twister", "finance", "correio", "americana", "goggles",
            "spotty", "discos", "neonbank");

    public static final Set<String> RISKY_TLDS = Strings.setOf(
            "zip", "mov", "xyz", "top", "click", "icu", "buzz", "rest", "cfd", "sbs", "cyou", "monster",
            "quest", "lol", "online", "site", "website", "shop", "store", "fun", "space", "club", "work",
            "support", "help", "live", "vip", "bond", "today", "pw", "su", "ws", "cc");

    public static final Set<String> REDIRECT_PARAMS = Strings.setOf(
            "url", "u", "q", "redirect", "redirect_url", "redirect_uri", "redirecturl", "redir", "next", "target",
            "dest", "destination", "continue", "link", "goto", "go", "r", "out", "to", "returnurl", "return",
            "return_to", "returnto", "forward", "rurl", "src", "site", "page");

    /** Palavras procuradas no nome do site (sem acentos e sem hífen). */
    public static final List<String> SUSPICIOUS_WORDS = Strings.listOf(
            "login", "signin", "logon", "seguranca", "security", "secure", "verifica", "verify", "validar",
            "validacao", "atualiza", "update", "desbloque", "bloquead", "suspens", "senha", "password",
            "premio", "premiad", "premiacao", "resgat", "sorteio", "regulariza", "pendencia", "suporte", "support",
            "confirma", "acesso", "cadastro", "recadastr", "restitui", "indeniza", "beneficio", "auxilio",
            "saque", "cashback", "promocao", "oferta", "desconto", "cupom", "boleto", "fatura", "segundavia",
            "2via", "rastreio", "rastreamento", "encomenda", "taxa", "pix", "token", "wallet", "carteira",
            "airdrop", "bonus", "gratis", "recompensa", "reembolso", "protecao", "antifraude");

    private final ThreatLookup lookup;
    private final List<Brand> brands;

    /** Analisador sem base local: só as verificações do próprio endereço. */
    public UrlAnalyzer() {
        this(InMemoryThreatLookup.EMPTY);
    }

    public UrlAnalyzer(ThreatLookup lookup) {
        this(lookup, BrandCatalog.BRANDS);
    }

    public UrlAnalyzer(ThreatLookup lookup, List<Brand> brands) {
        this.lookup = lookup;
        this.brands = brands;
    }

    public UrlAnalysis analyze(String input) {
        return analyze(input, 0);
    }

    private UrlAnalysis analyze(String input, int depth) {
        List<Finding> findings = new ArrayList<>();

        String oddScheme = UrlParser.nonWebScheme(input);
        if (oddScheme != null) {
            findings.add(nonWebSchemeFinding(oddScheme));
            return new UrlAnalysis(input, null, findings, Verdict.from(findings), null, null);
        }

        ParsedUrl p = UrlParser.parse(input);
        if (p == null) {
            return new UrlAnalysis(input, null, Collections.<Finding>emptyList(), Verdict.SEM_SINAIS, null, null);
        }

        String host = p.getCanonicalHost();
        boolean isIp = p.getIpv4() != null || p.isIpv6();

        // 1) Lista local de ameaças
        ThreatMatch match = lookup.matchUrl(p.lookupKeys());
        if (match == null) match = lookup.matchDomain(DomainUtils.hostAndParents(host));
        if (match != null) findings.add(blocklistFinding(match));

        // 2) Domínio oficial?
        Brand official = isIp ? null : officialBrandFor(p.getHost());
        if (official != null) {
            findings.add(new Finding(
                    "OFFICIAL_DOMAIN", Severity.INFO,
                    "Endereço oficial de " + official.getName(),
                    "O domínio " + p.getRegistrableDomain() + " pertence a " + official.getName() + "."));
        }

        // 3) Imitação de marca e alfabetos
        if (!isIp && official == null) brandChecks(p, findings);
        if (!isIp) unicodeChecks(p, findings);

        // 4) Truques no endereço
        trickChecks(p, official, findings);

        // 5) Redirecionamento
        UrlAnalysis redirect = null;
        if (depth < MAX_REDIRECT_DEPTH) {
            String target = findRedirectTarget(p);
            UrlAnalysis nested = target == null ? null : analyze(target, depth + 1);
            ParsedUrl destination = nested == null ? null : nested.getParsed();
            if (destination != null && !destination.getCanonicalHost().equals(host)) {
                redirect = nested;
                findings.add(new Finding(
                        "REDIRECT", Severity.INFO,
                        "Leva para outro site",
                        "Este link redireciona para " + destination.getUnicodeHost() + ". Analisamos o destino também."));
                boolean otherSite = !destination.getRegistrableDomain().equals(p.getRegistrableDomain());
                if (official != null && otherSite && nested.getOfficialBrand() == null) {
                    findings.add(new Finding(
                            "REDIRECT_VIA_TRUSTED", Severity.BAIXO,
                            "Usa um site conhecido para esconder o destino",
                            "O link começa em " + official.getName() + ", mas quem abre a página é "
                                    + destination.getRegistrableDomain() + "."));
                }
            }
        }

        Verdict own = Verdict.from(findings);
        Verdict verdict = redirect != null ? Verdict.worst(own, redirect.getVerdict()) : own;
        return new UrlAnalysis(input, p, sortedBySeverity(findings), verdict,
                official != null ? official.getName() : null, redirect);
    }

    /** Do mais grave ao menos grave; sinais de mesma gravidade mantêm a ordem em que foram achados. */
    private static List<Finding> sortedBySeverity(List<Finding> findings) {
        List<Finding> sorted = new ArrayList<>(findings);
        Collections.sort(sorted, (a, b) -> b.getSeverity().compareTo(a.getSeverity()));
        return sorted;
    }

    private Brand officialBrandFor(String host) {
        for (Brand b : brands) {
            if (b.isOfficialHost(host)) return b;
        }
        return null;
    }

    // ------------------------------------------------------------------ marcas

    private void brandChecks(ParsedUrl p, List<Finding> out) {
        String unicodeHost = p.getUnicodeHost();
        String skHost = Confusables.latinSkeleton(unicodeHost);
        boolean usedOtherAlphabet = !skHost.equals(unicodeHost) && !nonLatinScripts(unicodeHost).isEmpty();

        // Letras de outro alfabeto formando exatamente um endereço oficial: nubаnk.com.br (com "а" cirílico)
        if (!skHost.equals(p.getHost())) {
            Brand imitated = officialBrandFor(skHost);
            if (imitated != null) {
                out.add(new Finding(
                        "HOMOGRAPH", Severity.ALTO,
                        "Imita o endereço de " + imitated.getName() + " com letras falsas",
                        "Na tela parece \"" + skHost + "\", mas o endereço usa letras de outro alfabeto ou com acento. "
                                + "O endereço real é " + p.getHost() + "."));
                return;
            }
        }

        String suffix = DomainUtils.publicSuffix(skHost);
        String reg = DomainUtils.registrableDomain(skHost);
        String mainLabel = Strings.removeSuffix(reg, "." + suffix);
        List<String> subLabels = DomainUtils.subdomainLabels(skHost);
        String subPart = String.join(".", subLabels);
        List<String> words = suspiciousWords(skHost);

        String mainJoined = mainLabel.replace("-", "");
        List<String> mainTokens = Strings.splitNonEmpty(mainLabel, '-');
        String subJoined = String.join("", subLabels).replace("-", "");
        List<String> subTokens = new ArrayList<>();
        for (String label : subLabels) subTokens.addAll(Strings.splitNonEmpty(label, '-'));

        int brandFindings = 0;
        for (Brand brand : brands) {
            if (brandFindings >= 2) break;
            if (brand.isOfficialHost(skHost)) continue;

            // Endereço oficial inteiro usado como subdomínio: mercadolivre.com.br.ofertas.shop
            String disguisedOfficial = null;
            for (String domain : brand.getOfficialDomains()) {
                if (domain.indexOf('.') >= 0 && ("." + subPart + ".").contains("." + domain + ".")) {
                    disguisedOfficial = domain;
                    break;
                }
            }
            if (disguisedOfficial != null) {
                out.add(new Finding(
                        "BRAND_OFFICIAL_AS_SUBDOMAIN", Severity.ALTO,
                        "Disfarça o endereço de " + brand.getName(),
                        "O link começa com \"" + disguisedOfficial + "\", mas o site que abre é " + reg + ". "
                                + "O que vale é o final do endereço, não o começo."));
                brandFindings++;
                continue;
            }

            Hit inMain = keywordHit(brand, mainJoined, mainTokens);
            Hit hit = inMain != null ? inMain : keywordHit(brand, subJoined, subTokens);
            if (hit == null) continue;

            String where = inMain != null
                    ? "no nome do site (" + reg + ")"
                    : "no começo do endereço, mas o site é " + reg;
            String leetNote = hit.viaLeet ? " Ele troca letras por números ou símbolos para enganar." : "";
            String alphaNote = usedOtherAlphabet ? " Usa letras de outro alfabeto que imitam as nossas." : "";
            String wordsNote = words.isEmpty()
                    ? ""
                    : " Também usa palavras comuns em golpes: " + String.join(", ", words) + ".";
            Severity severity = brand.isWeak() && words.isEmpty() && !hit.viaLeet ? Severity.MEDIO : Severity.ALTO;
            out.add(new Finding(
                    hit.viaLeet ? "BRAND_LEET" : "BRAND_IN_HOST", severity,
                    "Usa o nome de " + brand.getName() + ", mas não é um site oficial",
                    "Aparece \"" + hit.term + "\" " + where
                            + ", que não está entre os endereços oficiais conhecidos (" + knownDomains(brand) + "…)."
                            + leetNote + alphaNote + wordsNote));
            brandFindings++;
        }

        if (brandFindings == 0) {
            Finding typo = typoCheck(mainJoined, mainTokens, reg);
            if (typo != null) {
                out.add(typo);
                brandFindings++;
            }
        }

        if (brandFindings == 0 && !words.isEmpty()) {
            out.add(new Finding(
                    "SUSPICIOUS_WORDS", words.size() >= 2 ? Severity.MEDIO : Severity.BAIXO,
                    "Palavras comuns em golpes no endereço",
                    "O endereço contém: " + String.join(", ", words) + ". Sites oficiais raramente usam isso no nome."));
        }

        // marca citada no caminho junto com palavra de golpe: site-qualquer.com/nubank/login
        if (brandFindings == 0) {
            String path = Confusables.latinSkeleton(UrlParser.percentDecode(p.getPath()))
                    .replace("-", "").replace("_", "");
            Brand brandInPath = brandCitedIn(path);
            if (brandInPath != null && containsAny(path, SUSPICIOUS_WORDS)) {
                out.add(new Finding(
                        "BRAND_IN_PATH", Severity.MEDIO,
                        "Cita " + brandInPath.getName() + ", mas o site é outro",
                        "O nome da marca aparece no caminho do link junto com termos de login ou pagamento, porém a página é de "
                                + reg + ", não de " + brandInPath.getName() + "."));
            }
        }
    }

    /** Até dois endereços oficiais da marca, para citar na explicação. */
    private static String knownDomains(Brand brand) {
        List<String> shown = new ArrayList<>();
        for (String domain : brand.getOfficialDomains()) {
            if (domain.indexOf('.') >= 0 && shown.size() < 2) shown.add(domain);
        }
        return String.join(", ", shown);
    }

    /** Primeira marca (de nome não genérico) cujo termo, com 5 letras ou mais, aparece no texto. */
    private Brand brandCitedIn(String text) {
        for (Brand b : brands) {
            if (b.isWeak()) continue;
            for (String k : b.getKeywords()) {
                if (k.length() >= 5 && text.contains(k)) return b;
            }
        }
        return null;
    }

    private static boolean containsAny(String text, List<String> words) {
        for (String w : words) {
            if (text.contains(w)) return true;
        }
        return false;
    }

    /** Termo da marca encontrado no endereço e se foi preciso "traduzir" números em letras para achá-lo. */
    private static final class Hit {
        final String term;
        final boolean viaLeet;

        Hit(String term, boolean viaLeet) {
            this.term = term;
            this.viaLeet = viaLeet;
        }
    }

    private static Hit keywordHit(Brand brand, String joined, List<String> tokens) {
        if (joined.isEmpty()) return null;
        // primeiro o texto como está; depois as versões com números trocados por letras
        Hit hit = keywordIn(brand, joined, false);
        if (hit != null) return hit;
        for (String variant : Confusables.leetVariants(joined)) {
            hit = keywordIn(brand, variant, true);
            if (hit != null) return hit;
        }
        for (String token : tokens) {
            if (brand.getTokens().contains(token)) return new Hit(token, false);
            for (String variant : Confusables.leetVariants(token)) {
                if (brand.getTokens().contains(variant)) return new Hit(variant, true);
            }
        }
        return null;
    }

    private static Hit keywordIn(Brand brand, String text, boolean viaLeet) {
        String cleaned = text;
        for (String ex : brand.getExcludes()) cleaned = cleaned.replace(ex, "#");
        for (String k : brand.getKeywords()) {
            if (cleaned.contains(k)) return new Hit(k, viaLeet);
        }
        return null;
    }

    private Finding typoCheck(String mainJoined, List<String> mainTokens, String reg) {
        Set<String> candidates = new LinkedHashSet<>();
        if (mainJoined.length() >= 6) candidates.add(mainJoined);
        for (String token : mainTokens) {
            if (token.length() >= 6) candidates.add(token);
        }
        for (String c : candidates) {
            if (BrandCatalog.ALL_OFFICIAL_LABELS.contains(c) || TYPO_SKIP.contains(c)) continue;
            for (Brand brand : brands) {
                for (String target : brand.getTypoTargets()) {
                    if (c.equals(target)) continue;
                    // nomes longos toleram dois erros; médios, um; curtos não são comparados
                    int maxDist = target.length() >= 9 ? 2 : (target.length() >= 6 ? 1 : 0);
                    if (maxDist == 0 || Math.abs(c.length() - target.length()) > maxDist) continue;
                    int d = osaDistance(c, target);
                    if (d >= 1 && d <= maxDist) {
                        return new Finding(
                                "BRAND_TYPO", Severity.ALTO,
                                "Nome parecido com " + brand.getName(),
                                "\"" + c + "\" lembra \"" + target + "\", mas o site é " + reg + ", que não é de "
                                        + brand.getName() + ". Endereço oficial: " + brand.mainDomain() + ".");
                    }
                }
            }
        }
        return null;
    }

    private static List<String> suspiciousWords(String skHost) {
        String reg = DomainUtils.registrableDomain(skHost);
        String suffix = DomainUtils.publicSuffix(skHost);
        String text = Strings.removeSuffix(skHost, "." + suffix).replace("-", "").replace(".", " ");
        List<String> found = new ArrayList<>();
        if (reg.equals(skHost) && text.length() < 4) return found;
        for (String word : SUSPICIOUS_WORDS) {
            if (found.size() < 4 && text.contains(word)) found.add(word);
        }
        return found;
    }

    // ---------------------------------------------------------------- alfabetos

    private void unicodeChecks(ParsedUrl p, List<Finding> out) {
        String unicodeHost = p.getUnicodeHost();
        if (!Strings.hasNonAscii(unicodeHost)) return;
        for (Finding f : out) {
            if (f.getCode().equals("HOMOGRAPH")) return;
        }

        List<String> labels = Strings.split(unicodeHost, '.');
        boolean mixed = false;
        boolean looksLatin = false;
        for (String label : labels) {
            if (Confusables.scripts(label).size() > 1) mixed = true;
            String sk = Confusables.latinSkeleton(label);
            if (!sk.equals(label) && isPlainAscii(sk)) looksLatin = true;
        }
        Set<Character.UnicodeScript> nonLatin = nonLatinScripts(unicodeHost);
        List<String> names = new ArrayList<>();
        for (Character.UnicodeScript script : nonLatin) names.add(scriptName(script));
        String alphabets = String.join(", ", names);

        if (mixed) {
            out.add(new Finding(
                    "MIXED_SCRIPTS", Severity.ALTO,
                    "Mistura letras de alfabetos diferentes",
                    "O endereço \"" + unicodeHost + "\" mistura letras latinas com letras de outro alfabeto ("
                            + alphabets + "). Isso é usado para imitar sites conhecidos. Endereço real: "
                            + p.getHost() + "."));
        } else if (!nonLatin.isEmpty() && looksLatin) {
            out.add(new Finding(
                    "LOOKALIKE_SCRIPT", Severity.MEDIO,
                    "Letras de outro alfabeto que parecem latinas",
                    "\"" + unicodeHost + "\" é escrito em " + alphabets + ", mas parece \""
                            + Confusables.latinSkeleton(unicodeHost) + "\". Endereço real: " + p.getHost() + "."));
        } else {
            out.add(new Finding(
                    "IDN", Severity.INFO,
                    "Endereço com acentos ou caracteres especiais",
                    "Confira o endereço com atenção: " + unicodeHost + " (registrado como " + p.getHost() + ")."));
        }
    }

    /** Alfabetos do texto, fora o latino, em ordem fixa. */
    private static Set<Character.UnicodeScript> nonLatinScripts(String s) {
        Set<Character.UnicodeScript> out = new TreeSet<>(Confusables.scripts(s));
        out.remove(Character.UnicodeScript.LATIN);
        return out;
    }

    /** Só letras de a a z, números e hífen. */
    private static boolean isPlainAscii(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return false;
        }
        return true;
    }

    private static String scriptName(Character.UnicodeScript s) {
        switch (s) {
            case CYRILLIC: return "cirílico";
            case GREEK: return "grego";
            case ARMENIAN: return "armênio";
            case LATIN: return "latino";
            case HAN: return "chinês";
            case ARABIC: return "árabe";
            case HEBREW: return "hebraico";
            default: return Strings.lower(s.name());
        }
    }

    // ------------------------------------------------------------------- truques

    private void trickChecks(ParsedUrl p, Brand official, List<Finding> out) {
        String host = p.getCanonicalHost();
        String reg = p.getRegistrableDomain();

        String userInfo = p.getUserInfo();
        if (!Strings.isNullOrEmpty(userInfo)) {
            String fake = Strings.substringBefore(userInfo, ':');
            if (fake.indexOf('.') >= 0) {
                out.add(new Finding(
                        "AT_TRICK", Severity.ALTO,
                        "Truque do @ no endereço",
                        "O link parece ser de \"" + fake + "\", mas tudo antes do @ é ignorado. O site que abre é "
                                + p.getUnicodeHost() + "."));
            } else {
                out.add(new Finding(
                        "USERINFO", Severity.MEDIO,
                        "Endereço com usuário embutido",
                        "O link tem \"" + userInfo + "@\" antes do site. Isso é incomum e pode esconder o destino real."));
            }
        }

        DomainUtils.Ipv4 ip = p.getIpv4();
        if (ip != null) {
            if (ip.isDisguised()) {
                out.add(new Finding(
                        "IP_DISGUISED", Severity.ALTO,
                        "Endereço IP disfarçado",
                        "\"" + p.getHost() + "\" é, na verdade, o IP " + ip.getCanonical()
                                + " escrito de forma estranha para não ser reconhecido."));
            } else {
                out.add(new Finding(
                        "IP_HOST", Severity.MEDIO,
                        "Usa um número de IP em vez de nome",
                        "Sites legítimos quase nunca enviam links como " + ip.getCanonical()
                                + ". É comum em golpes e downloads de vírus."));
            }
        }
        if (p.isIpv6()) {
            out.add(new Finding(
                    "IPV6_HOST", Severity.MEDIO,
                    "Usa um endereço IPv6 em vez de nome",
                    "Links para endereços numéricos (" + p.getHost() + ") são incomuns e escondem quem é o dono do site."));
        }

        if (p.isHostPercentEncoded()) {
            out.add(new Finding(
                    "HOST_ENCODED", Severity.MEDIO,
                    "Nome do site codificado",
                    "O nome do site foi escrito com códigos (%xx) para ficar ilegível. O site real é "
                            + p.getUnicodeHost() + "."));
        }

        Integer port = p.getPort();
        if (port != null && port != 80 && port != 443) {
            out.add(new Finding(
                    "ODD_PORT", Severity.BAIXO,
                    "Porta incomum (" + port + ")",
                    "Sites comuns não usam \":" + port + "\" no endereço."));
        }

        if (p.getScheme().equals("http") && !p.isSchemeAssumed()) {
            out.add(new Finding(
                    "NO_HTTPS", Severity.BAIXO,
                    "Sem conexão segura (http)",
                    "Os dados enviados para este endereço não são protegidos. Nunca digite senhas em sites http."));
        }

        if (SHORTENERS.contains(reg) || SHORTENERS.contains(host)) {
            out.add(new Finding(
                    "SHORTENER", Severity.MEDIO,
                    "Link encurtado esconde o destino",
                    reg + " é um encurtador: não dá para saber, sem abrir, para onde ele leva. "
                            + "Desconfie se recebeu por mensagem ou e-mail."));
        }

        // nomes de arquivo citados no link: o último trecho do caminho e os valores da query
        List<String> fileNames = new ArrayList<>();
        fileNames.add(Strings.lower(UrlParser.percentDecode(Strings.substringAfterLast(p.getPath(), '/'))));
        for (UrlParser.Param param : UrlParser.queryParams(p.getQuery())) {
            fileNames.add(Strings.substringAfterLast(Strings.lower(param.getValue()), '/'));
        }
        String exe = firstExtension(fileNames, EXECUTABLE_EXTENSIONS);
        if (exe != null) {
            boolean app = exe.equals("apk") || exe.equals("xapk") || exe.equals("apks");
            out.add(new Finding(
                    "EXECUTABLE_DOWNLOAD", Severity.ALTO,
                    app ? "Baixa um aplicativo (.apk)" : "Baixa um programa (." + exe + ")",
                    app
                            ? "Instalar aplicativos fora da Play Store é a forma mais comum de golpe com vírus bancário. "
                            + "Bancos e lojas nunca pedem isso por mensagem."
                            : "O link baixa um arquivo executável, que pode instalar vírus."));
        } else {
            String archive = firstExtension(fileNames, ARCHIVE_EXTENSIONS);
            if (archive != null) {
                out.add(new Finding(
                        "ARCHIVE_DOWNLOAD", Severity.BAIXO,
                        "Baixa um arquivo compactado (." + archive + ")",
                        "Arquivos compactados podem esconder programas. Verifique o arquivo no Klin Kercher antes de abrir."));
            }
        }

        if (official == null && ip == null && !p.isIpv6()) {
            String tld = Strings.substringAfterLast(host, '.');
            if (FREE_TLDS.contains(tld)) {
                out.add(new Finding(
                        "FREE_TLD", Severity.MEDIO,
                        "Terminação gratuita (." + tld + ")",
                        "Domínios ." + tld + " são gratuitos e muito usados em golpes."));
            } else if (RISKY_TLDS.contains(tld)) {
                out.add(new Finding(
                        "RISKY_TLD", Severity.BAIXO,
                        "Terminação muito usada em golpes (." + tld + ")",
                        "Domínios ." + tld + " são baratos e aparecem com frequência em links falsos."));
            }
            int subdomains = DomainUtils.subdomainLabels(host).size();
            if (subdomains >= 4) {
                out.add(new Finding(
                        "MANY_SUBDOMAINS", Severity.BAIXO,
                        "Endereço com muitas partes",
                        "O endereço tem " + subdomains + " partes antes do site real (" + reg
                                + "), um jeito de esconder o nome verdadeiro."));
            }
            // Daqui em diante vale o nome como aparece na tela: em punycode ("xn--po-sia"), um endereço
            // com acento como pão.com.br ganharia hífens e letras que o usuário nunca vê.
            String shownHost = p.getUnicodeHost();
            if (shownHost.length() > 60) {
                out.add(new Finding(
                        "LONG_HOST", Severity.BAIXO,
                        "Nome de site muito longo",
                        "Nomes longos demais costumam ser usados para que você não veja o final do endereço."));
            }
            if (Strings.count(DomainUtils.mainLabel(shownHost), '-') >= 3) {
                out.add(new Finding(
                        "MANY_HYPHENS", Severity.BAIXO,
                        "Muitos hífens no nome",
                        "Nomes como \"a-b-c-d.com\" são típicos de sites falsos criados às pressas."));
            }
        }
    }

    /** Extensão (da lista) do primeiro nome de arquivo que termina com uma delas; null se nenhum. */
    private static String firstExtension(List<String> fileNames, List<String> extensions) {
        for (String name : fileNames) {
            for (String ext : extensions) {
                if (name.endsWith("." + ext)) return ext;
            }
        }
        return null;
    }

    // --------------------------------------------------------------- redirecionamento

    private static String findRedirectTarget(ParsedUrl p) {
        List<UrlParser.Param> params = UrlParser.queryParams(p.getQuery());
        // parâmetros com nome típico de redirecionamento (url=, q=, next=…) são olhados primeiro
        List<UrlParser.Param> ordered = new ArrayList<>();
        for (UrlParser.Param param : params) {
            if (REDIRECT_PARAMS.contains(Strings.lower(param.getName()))) ordered.add(param);
        }
        for (UrlParser.Param param : params) {
            if (!REDIRECT_PARAMS.contains(Strings.lower(param.getName()))) ordered.add(param);
        }
        for (UrlParser.Param param : ordered) {
            String v = Strings.trim(param.getValue());
            // o destino pode vir codificado mais de uma vez
            for (int i = 0; i < 2; i++) {
                if (v.indexOf('%') >= 0) v = UrlParser.percentDecode(v);
            }
            String lower = Strings.lower(v);
            if (lower.startsWith("http://") || lower.startsWith("https://")) return v;
            if (lower.startsWith("//") && v.length() > 3) return "https:" + v;
            if (lower.startsWith("www.") && v.indexOf('.') >= 0) return v;
        }
        // fragmento com endereço completo (ex.: site.com/#https://outro.com)
        String fragment = p.getFragment();
        if (fragment != null) {
            String d = UrlParser.percentDecode(fragment);
            if (d.startsWith("http://") || d.startsWith("https://")) return d;
        }
        return null;
    }

    // ------------------------------------------------------------------- outros

    private static Finding nonWebSchemeFinding(String scheme) {
        switch (scheme) {
            case "javascript":
            case "vbscript":
                return new Finding(
                        "SCRIPT_SCHEME", Severity.ALTO,
                        "Não é um site: é um código (" + scheme + ":)",
                        "Ao tocar, este \"link\" executa um código no navegador. Não abra.");
            case "data":
                return new Finding(
                        "DATA_SCHEME", Severity.ALTO,
                        "Página escondida dentro do link (data:)",
                        "O conteúdo vem embutido no próprio link, técnica usada para criar páginas falsas sem site.");
            default:
                return new Finding(
                        "OTHER_SCHEME", Severity.MEDIO,
                        "Link incomum (" + scheme + ":)",
                        "Este link não abre um site normal e pode acionar recursos do aparelho.");
        }
    }

    private static Finding blocklistFinding(ThreatMatch m) {
        String what = m.getKind() == ThreatMatch.Kind.URL ? "Este endereço" : "O site " + m.getValue();
        String label = Strings.isNullOrBlank(m.getLabel()) ? "" : " Tipo: " + m.getLabel() + ".";
        String source = m.getSource() == null ? "" : " Fonte: " + m.getSource() + ".";
        return new Finding(
                "BLOCKLIST", Severity.CRITICO,
                "Está na lista de ameaças conhecidas",
                what + " consta na base local de links maliciosos." + label + source);
    }

    /** Distância de edição com troca de letras vizinhas (Damerau-Levenshtein restrita). */
    public static int osaDistance(String a, String b) {
        int n = a.length();
        int m = b.length();
        int[][] d = new int[n + 1][m + 1];
        for (int i = 0; i <= n; i++) d[i][0] = i;
        for (int j = 0; j <= m; j++) d[0][j] = j;
        for (int i = 1; i <= n; i++) {
            for (int j = 1; j <= m; j++) {
                int cost = a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1;
                int v = Math.min(Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1), d[i - 1][j - 1] + cost);
                if (i > 1 && j > 1 && a.charAt(i - 1) == b.charAt(j - 2) && a.charAt(i - 2) == b.charAt(j - 1)) {
                    v = Math.min(v, d[i - 2][j - 2] + 1);
                }
                d[i][j] = v;
            }
        }
        return d[n][m];
    }
}
