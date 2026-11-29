package com.example.klin_kercher.core.importer;

import com.example.klin_kercher.core.Strings;
import com.example.klin_kercher.core.url.DomainUtils;
import com.example.klin_kercher.core.url.ParsedUrl;
import com.example.klin_kercher.core.url.UrlParser;

import java.io.BufferedReader;
import java.io.IOException;
import java.net.IDN;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Lê listas de ameaças nos formatos mais comuns:
 *
 * Hashes: um por linha, com ou sem comentários (#, //, ;), ou CSV
 * (ex.: exportação do MalwareBazaar). Aceita SHA-256, SHA-1 e MD5.
 *
 * Domínios e endereços: um por linha, arquivo hosts ("0.0.0.0 site.com"),
 * regras AdBlock ("||site.com^"), endereços completos (URLhaus, OpenPhish) ou CSV.
 *
 * Endereços completos viram uma regra para o endereço exato e, quando o site não é
 * uma plataforma compartilhada (Google Drive, GitHub…), também uma regra para o site inteiro.
 */
public final class ListImporter {

    private ListImporter() {
    }

    /** Limite de itens por lista, para uma lista gigante não esgotar a memória do aparelho. */
    public static final int DEFAULT_MAX_ENTRIES = 2_000_000;

    /** Texto hexadecimal com o tamanho exato de um SHA-256 (64), SHA-1 (40) ou MD5 (32). */
    private static final Pattern HEX_TOKEN =
            Pattern.compile("(?i)(?<![0-9a-f])([0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-f])");
    private static final Pattern HASH_HEADER = Pattern.compile("(?i)sha256|sha1|md5|hash");
    private static final Pattern DOMAIN_RE = Pattern.compile(
            "^(?=.{3,253}$)([a-z0-9_](?:[a-z0-9_\\-]{0,61}[a-z0-9])?\\.)+(?:[a-z]{2,63}|xn--[a-z0-9\\-]{1,59})$");
    private static final Pattern WHITESPACE = Pattern.compile("\\s+");
    private static final Pattern DEFANGED_PREFIX = Pattern.compile("(?i)^hxxp");
    private static final String BOM = "﻿";

    private static final Set<String> IGNORED_HOSTS = Strings.setOf(
            "localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost", "ip6-loopback",
            "0.0.0.0", "127.0.0.1", "255.255.255.255", "::1");

    /** Primeira coluna de uma linha no formato do arquivo hosts. */
    private static final Set<String> HOSTS_FILE_ADDRESSES = Strings.setOf("0.0.0.0", "127.0.0.1", "::", "::1");

    /** Nomes de coluna que trazem o nome da ameaça num CSV de hashes. */
    private static final Set<String> SIGNATURE_COLUMNS = Strings.setOf("signature", "malware", "family", "threat");

    /**
     * Sites onde qualquer pessoa hospeda arquivos. Um link malicioso nesses sites
     * não torna o site inteiro malicioso, então só o endereço exato é bloqueado.
     */
    public static final Set<String> SHARED_PLATFORMS = Strings.setOf(
            "google.com", "googleusercontent.com", "googleapis.com", "github.com", "githubusercontent.com",
            "gitlab.com", "bitbucket.org", "dropbox.com", "dropboxusercontent.com", "onedrive.live.com", "1drv.ms",
            "live.com", "sharepoint.com", "microsoft.com", "mega.nz", "mediafire.com", "discord.com", "discordapp.com",
            "discordapp.net", "t.me", "telegram.org", "facebook.com", "instagram.com", "whatsapp.com", "twitter.com",
            "x.com", "youtube.com", "amazonaws.com", "cloudfront.net", "azureedge.net", "windows.net", "wetransfer.com",
            "we.tl", "pastebin.com", "archive.org", "sourceforge.net", "linkedin.com", "notion.so", "notion.site",
            "canva.com", "figma.com", "forms.gle", "docs.google.com", "drive.google.com", "sites.google.com",
            "firebasestorage.googleapis.com", "r2.dev", "ipfs.io", "cloudflare-ipfs.com", "4shared.com", "anonfiles.com",
            "bit.ly", "tinyurl.com", "cutt.ly", "is.gd", "rebrand.ly", "wixsite.com", "weebly.com", "blogspot.com",
            "wordpress.com", "yahoo.com", "outlook.com", "office.com", "apple.com", "icloud.com", "adobe.com",
            "transfer.sh", "catbox.moe", "imgur.com", "goo.gl", "tiny.cc", "ow.ly", "linktr.ee");

    // ------------------------------------------------------------------ hashes

    public static ImportResult parseHashes(BufferedReader reader) throws IOException {
        return parseHashes(reader, DEFAULT_MAX_ENTRIES);
    }

    public static ImportResult parseHashes(BufferedReader reader, int maxEntries) throws IOException {
        List<ThreatEntry> out = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        int skipped = 0;
        // Em CSV com cabeçalho, só as colunas de hash são lidas (evita pegar "imphash" e afins).
        CsvHashHeader header = null;

        String raw;
        while ((raw = reader.readLine()) != null && out.size() < maxEntries) {
            String line = cleanLine(raw);
            if (line.isEmpty()) continue;
            if (isComment(line)) {
                // cabeçalho CSV comentado, como no MalwareBazaar: # "first_seen_utc","sha256_hash",...,"signature"
                String h = Strings.trimStart(line, '#', '/', ';', '!', ' ');
                if (header == null && h.indexOf(',') >= 0 && HASH_HEADER.matcher(h).find()) {
                    header = new CsvHashHeader(h);
                }
                continue;
            }
            if (header == null && line.indexOf(',') >= 0 && !HEX_TOKEN.matcher(line).find()) {
                header = new CsvHashHeader(line);
                continue;
            }

            List<String> cols = line.indexOf(',') >= 0 || line.indexOf('"') >= 0 ? csvColumns(line) : null;
            String source = line;
            if (cols != null && header != null && !header.hashCols.isEmpty()) {
                List<String> picked = new ArrayList<>();
                for (int col : header.hashCols) {
                    if (col < cols.size()) picked.add(cols.get(col));
                }
                source = String.join(" ", picked);
            }

            List<String> tokens = new ArrayList<>();
            Matcher m = HEX_TOKEN.matcher(source);
            while (m.find()) tokens.add(Strings.lower(m.group()));
            if (tokens.isEmpty()) {
                skipped++;
                continue;
            }

            String label = null;
            if (cols != null && header != null && header.signatureCol >= 0 && header.signatureCol < cols.size()) {
                String value = cols.get(header.signatureCol);
                if (!Strings.isBlank(value) && !value.equals("n/a")) label = value;
            }
            for (String token : tokens) {
                if (seen.add(token)) out.add(new ThreatEntry(token, label));
            }
        }
        return new ImportResult(out, Collections.<ThreatEntry>emptyList(), Collections.<ThreatEntry>emptyList(), skipped);
    }

    /** Posição das colunas que interessam num CSV de hashes. */
    private static final class CsvHashHeader {
        /** Coluna com o nome da ameaça; -1 se não houver. */
        final int signatureCol;
        final List<Integer> hashCols = new ArrayList<>();

        CsvHashHeader(String headerLine) {
            List<String> cols = csvColumns(headerLine);
            int signature = -1;
            for (int i = 0; i < cols.size(); i++) {
                String c = Strings.lower(cols.get(i));
                if (signature < 0 && SIGNATURE_COLUMNS.contains(c)) signature = i;
                boolean isHash = c.contains("sha256") || c.contains("sha1") || c.contains("md5") || c.equals("hash");
                if (isHash && !c.contains("imphash")) hashCols.add(i);
            }
            signatureCol = signature;
        }
    }

    // ---------------------------------------------------------- domínios e URLs

    public static ImportResult parseDomainsAndUrls(BufferedReader reader) throws IOException {
        return parseDomainsAndUrls(reader, DEFAULT_MAX_ENTRIES);
    }

    public static ImportResult parseDomainsAndUrls(BufferedReader reader, int maxEntries) throws IOException {
        Map<String, ThreatEntry> domains = new LinkedHashMap<>();
        Map<String, ThreatEntry> urls = new LinkedHashMap<>();
        int skipped = 0;
        int threatCol = -1;
        int urlCol = -1;

        String raw;
        while ((raw = reader.readLine()) != null && domains.size() + urls.size() < maxEntries) {
            String line = cleanLine(raw);
            if (line.isEmpty()) continue;
            if (isComment(line) || line.startsWith("[")) {
                // cabeçalho CSV comentado (URLhaus): # id,dateadded,url,url_status,last_online,threat,tags,...
                String h = Strings.trimStart(line, '#', ' ');
                if (h.indexOf(',') >= 0 && Strings.lower(h).contains("url")) {
                    List<String> cols = csvColumns(h);
                    urlCol = indexOfIgnoreCase(cols, "url");
                    threatCol = indexOfIgnoreCase(cols, "threat");
                }
                continue;
            }
            // AdBlock: exceções (@@) não são bloqueios
            if (line.startsWith("@@")) continue;

            List<String> candidates = new ArrayList<>();
            String label = null;
            if (line.indexOf(',') >= 0 || line.indexOf('"') >= 0) {
                List<String> cols = csvColumns(line);
                if (urlCol >= 0 && cols.size() > urlCol) {
                    candidates.add(cols.get(urlCol));
                    if (threatCol >= 0 && threatCol < cols.size() && !Strings.isBlank(cols.get(threatCol))) {
                        label = cols.get(threatCol);
                    }
                } else {
                    for (String col : cols) {
                        if (col.indexOf('.') >= 0) candidates.add(col);
                    }
                }
            } else {
                // remove comentário no fim da linha
                line = Strings.trim(Strings.substringBefore(Strings.substringBefore(line, " #"), "\t#"));
                List<String> parts = Arrays.asList(WHITESPACE.split(line));
                if (parts.size() >= 2 && HOSTS_FILE_ADDRESSES.contains(parts.get(0))) {
                    candidates.addAll(parts.subList(1, parts.size())); // formato hosts
                } else if (!parts.isEmpty()) {
                    candidates.add(parts.get(0));
                }
            }

            boolean used = false;
            for (String candidate : candidates) {
                Classified item = classify(candidate);
                if (item == null) continue;
                if (item.urlKey == null) {
                    // só o domínio
                    if (!IGNORED_HOSTS.contains(item.host)) {
                        putIfAbsent(domains, item.host, label);
                        used = true;
                    }
                } else {
                    // endereço completo
                    putIfAbsent(urls, item.urlKey, label);
                    used = true;
                    if (!IGNORED_HOSTS.contains(item.host) && !isSharedPlatform(item.host)) {
                        putIfAbsent(domains, item.host, label);
                    }
                }
            }
            if (!used) skipped++;
        }
        return new ImportResult(Collections.<ThreatEntry>emptyList(), new ArrayList<>(domains.values()),
                new ArrayList<>(urls.values()), skipped);
    }

    private static void putIfAbsent(Map<String, ThreatEntry> map, String value, String label) {
        if (!map.containsKey(value)) map.put(value, new ThreatEntry(value, label));
    }

    private static int indexOfIgnoreCase(List<String> cols, String name) {
        for (int i = 0; i < cols.size(); i++) {
            if (cols.get(i).equalsIgnoreCase(name)) return i;
        }
        return -1;
    }

    /** Um item de lista já interpretado: só um domínio ({@code urlKey} nulo) ou um endereço completo. */
    private static final class Classified {
        final String host;
        final String urlKey;

        Classified(String host, String urlKey) {
            this.host = host;
            this.urlKey = urlKey;
        }
    }

    private static Classified domainOrNull(String raw) {
        String domain = normalizeDomain(raw);
        return domain == null ? null : new Classified(domain, null);
    }

    private static Classified classify(String raw) {
        String s = Strings.trim(Strings.trim(raw), '"', '\'');
        if (s.isEmpty()) return null;
        // AdBlock: ||site.com^ ou ||site.com^$third-party
        if (s.startsWith("||")) {
            s = s.substring(2);
            s = Strings.substringBefore(Strings.substringBefore(Strings.substringBefore(s, '^'), '$'), '/');
            return domainOrNull(s);
        }
        if (s.startsWith("|")) s = s.substring(1);
        String lower = Strings.lower(s);
        boolean hasScheme = lower.startsWith("http://") || lower.startsWith("https://") || lower.startsWith("hxxp");
        boolean hasPath = firstIndexOf(s, '/', '?') > 0;
        if (!hasScheme && !hasPath) {
            return domainOrNull(Strings.removePrefix(Strings.removePrefix(s, "*."), "."));
        }
        ParsedUrl p = UrlParser.parse(DEFANGED_PREFIX.matcher(s).replaceFirst("http"));
        if (p == null) return null;
        boolean pathIsRoot = p.getPath().isEmpty() || p.getPath().equals("/");
        if (pathIsRoot && Strings.isNullOrEmpty(p.getQuery())) {
            return domainOrNull(p.getCanonicalHost());
        }
        return new Classified(p.getCanonicalHost(), p.lookupKeys().get(0));
    }

    /** Posição do primeiro dos dois caracteres que aparecer; -1 se nenhum aparecer. */
    private static int firstIndexOf(String s, char a, char b) {
        int ia = s.indexOf(a);
        int ib = s.indexOf(b);
        if (ia < 0) return ib;
        if (ib < 0) return ia;
        return Math.min(ia, ib);
    }

    /** Valida e normaliza um nome de domínio ou IPv4. Retorna null se for inválido. */
    public static String normalizeDomain(String raw) {
        String d = Strings.lower(Strings.trimEnd(Strings.trim(raw), '.'));
        if (d.isEmpty() || d.length() > 253) return null;
        DomainUtils.Ipv4 ip = DomainUtils.parseIpv4(d);
        if (ip != null) return ip.isDisguised() ? null : ip.getCanonical();
        if (Strings.hasNonAscii(d)) {
            try {
                d = Strings.lower(IDN.toASCII(d));
            } catch (IllegalArgumentException e) {
                return null;
            }
        }
        return DOMAIN_RE.matcher(d).matches() ? d : null;
    }

    public static boolean isSharedPlatform(String host) {
        for (String platform : SHARED_PLATFORMS) {
            if (DomainUtils.isSameOrSubdomain(host, platform)) return true;
        }
        return false;
    }

    /** Tira espaços das pontas e a marca invisível (BOM) que alguns editores põem no começo do arquivo. */
    private static String cleanLine(String raw) {
        String line = Strings.trim(raw);
        return line.startsWith(BOM) ? Strings.trim(line.substring(BOM.length())) : line;
    }

    private static boolean isComment(String line) {
        return line.startsWith("#") || line.startsWith("//") || line.startsWith(";") || line.startsWith("!");
    }

    /** Divide uma linha CSV respeitando aspas. */
    public static List<String> csvColumns(String line) {
        List<String> out = new ArrayList<>();
        StringBuilder sb = new StringBuilder();
        boolean inQuotes = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '"' && inQuotes && i + 1 < line.length() && line.charAt(i + 1) == '"') {
                sb.append('"'); // aspas duplicadas dentro de aspas valem uma aspa
                i++;
            } else if (c == '"') {
                inQuotes = !inQuotes;
            } else if (c == ',' && !inQuotes) {
                out.add(Strings.trim(sb.toString()));
                sb.setLength(0);
            } else {
                sb.append(c);
            }
        }
        out.add(Strings.trim(sb.toString()));
        return out;
    }
}
