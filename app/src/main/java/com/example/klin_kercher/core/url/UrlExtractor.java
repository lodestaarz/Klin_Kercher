package com.example.klin_kercher.core.url;

import com.example.klin_kercher.core.Strings;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Encontra links dentro de um texto qualquer, como uma mensagem compartilhada do WhatsApp
 * ("Seu pacote foi taxado, pague em https://…").
 */
public final class UrlExtractor {

    private UrlExtractor() {
    }

    /** Quantidade de links devolvida quando o limite não é informado. */
    public static final int DEFAULT_LIMIT = 5;

    /** Links que começam com http://, https://, hxxp:// (forma "desarmada") ou www. */
    private static final Pattern EXPLICIT =
            Pattern.compile("(?i)\\b(?:https?://|hxxps?://|www\\.)[^\\s<>\"'`]+");

    /** Terminações aceitas para endereços escritos sem http:// nem www. */
    private static final Set<String> BARE_TLDS = Strings.setOf(
            "com", "br", "net", "org", "info", "biz", "io", "co", "me", "app", "dev", "xyz", "top", "shop", "store",
            "online", "site", "website", "click", "link", "live", "ly", "gl", "to", "cc", "ws", "tk", "ml", "ga", "cf", "gq",
            "icu", "buzz", "vip", "club", "fun", "space", "pw", "ru", "cn", "us", "uk", "pt", "es", "de", "fr", "it", "in",
            "zip", "mov", "sbs", "cfd", "rest", "bond", "today", "page", "gov", "edu", "tv", "fm", "ai", "gg", "id", "at");

    /** Endereços "soltos", como exemplo.com.br/pagina. O grupo 1 é a terminação. */
    private static final Pattern BARE = Pattern.compile(
            "(?i)(?<![\\w@./\\-])(?:[a-z0-9\\u00a1-\\uffff](?:[a-z0-9\\u00a1-\\uffff\\-]{0,61}[a-z0-9\\u00a1-\\uffff])?\\.)+"
                    + "([a-z\\u00a1-\\uffff]{2,24})(?::\\d{2,5})?(?:/[^\\s<>\"'`]*)?");

    private static final Pattern DEFANGED_PREFIX = Pattern.compile("(?i)^hxxp");

    /** Pontuação que costuma vir colada no fim de um link, mas não faz parte dele (inclui » e ”). */
    private static final char[] TRAILING =
            {'.', ',', ';', ':', '!', '?', ']', '}', '\'', '"', '»', '”', '>', '*'};

    public static List<String> extract(String text) {
        return extract(text, DEFAULT_LIMIT);
    }

    /** Retorna até {@code limit} links, na ordem em que aparecem e sem repetição. */
    public static List<String> extract(String text, int limit) {
        // posição no texto → link encontrado ali
        TreeMap<Integer, String> found = new TreeMap<>();

        Matcher explicit = EXPLICIT.matcher(text);
        while (explicit.find()) found.put(explicit.start(), clean(explicit.group()));

        Matcher bare = BARE.matcher(text);
        while (bare.find()) {
            if (isInsideAnother(found, bare.start())) continue;
            String tld = Strings.lower(bare.group(1));
            if (!BARE_TLDS.contains(tld) && !Strings.hasNonAscii(tld)) continue;
            found.put(bare.start(), clean(bare.group()));
        }

        Set<String> unique = new LinkedHashSet<>();
        for (String link : found.values()) {
            String fixed = DEFANGED_PREFIX.matcher(link).replaceFirst("http");
            if (fixed.length() > 3) unique.add(fixed);
        }
        List<String> out = new ArrayList<>(unique);
        return out.size() > limit ? new ArrayList<>(out.subList(0, limit)) : out;
    }

    /** true se a posição cai dentro de um link já encontrado. */
    private static boolean isInsideAnother(Map<Integer, String> found, int position) {
        for (Map.Entry<Integer, String> e : found.entrySet()) {
            int start = e.getKey();
            if (position >= start && position < start + e.getValue().length()) return true;
        }
        return false;
    }

    private static String clean(String s) {
        String out = s;
        while (true) {
            String before = out;
            out = Strings.trimEnd(out, TRAILING);
            // parêntese final só faz parte do link se houver um de abertura
            while (out.endsWith(")") && Strings.count(out, '(') < Strings.count(out, ')')) {
                out = out.substring(0, out.length() - 1);
            }
            if (out.equals(before)) return out;
        }
    }
}
