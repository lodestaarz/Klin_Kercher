package com.example.klin_kercher.core.url;

import com.example.klin_kercher.core.Strings;

import java.io.ByteArrayOutputStream;
import java.net.IDN;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Lê endereços do jeito tolerante dos navegadores. */
public final class UrlParser {

    private UrlParser() {
    }

    private static final Pattern SCHEME_RE = Pattern.compile("^([a-zA-Z][a-zA-Z0-9+.\\-]*):");

    /** Esquemas que não são páginas da web e por si só merecem atenção. */
    public static final Set<String> NON_WEB_SCHEMES =
            Strings.setOf("javascript", "data", "vbscript", "file", "intent", "content", "blob");

    /** Esquemas de outros apps (e-mail, telefone…), que não são sites. */
    public static final Set<String> OTHER_APP_SCHEMES =
            Strings.setOf("mailto", "tel", "sms", "smsto", "geo", "market", "whatsapp", "tg", "about");

    /** Um par chave=valor da query, já decodificado. */
    public static final class Param {
        private final String name;
        private final String value;

        Param(String name, String value) {
            this.name = name;
            this.value = value;
        }

        public String getName() {
            return name;
        }

        public String getValue() {
            return value;
        }
    }

    /** Esquema sem "//" (javascript:, data:…). Retorna o esquema em minúsculas ou null. */
    public static String nonWebScheme(String input) {
        Matcher m = SCHEME_RE.matcher(Strings.trim(input));
        if (!m.find()) return null;
        String s = Strings.lower(m.group(1));
        return NON_WEB_SCHEMES.contains(s) ? s : null;
    }

    /**
     * Lê um endereço: aceita sem "http://", trata "\" como "/", usa o último "@" para
     * separar usuário de host etc. Retorna null se não houver um host utilizável.
     */
    public static ParsedUrl parse(String rawInput) {
        String input = Strings.trim(Strings.trim(Strings.trim(rawInput), '<', '>', '"', '\'', '`'));
        if (input.isEmpty()) return null;
        // remove quebras invisíveis que os navegadores também ignoram
        input = input.replace("\n", "").replace("\r", "").replace("\t", "");
        input = input.replace('\\', '/');

        String scheme = "http";
        boolean schemeAssumed = true;
        String rest = input;
        Matcher schemeMatch = SCHEME_RE.matcher(input);
        if (schemeMatch.find()) {
            String s = Strings.lower(schemeMatch.group(1));
            String afterColon = input.substring(schemeMatch.end());
            if (afterColon.startsWith("//") || s.equals("http") || s.equals("https")) {
                // o segundo caso é "https:exemplo.com", que os navegadores corrigem
                scheme = s;
                schemeAssumed = false;
                rest = Strings.trimStart(afterColon, '/');
            } else if (NON_WEB_SCHEMES.contains(s) || OTHER_APP_SCHEMES.contains(s)) {
                return null;
            }
            // senão é algo como "exemplo.com:8080/x": o "esquema" era o host
        } else if (rest.startsWith("//")) {
            rest = Strings.trimStart(rest, '/');
        }

        int authorityEnd = rest.length();
        for (int i = 0; i < rest.length(); i++) {
            char c = rest.charAt(i);
            if (c == '/' || c == '?' || c == '#') {
                authorityEnd = i;
                break;
            }
        }
        String authority = rest.substring(0, authorityEnd);
        String afterAuthority = rest.substring(authorityEnd);

        String userInfo = null;
        String hostPort = authority;
        int at = authority.lastIndexOf('@');
        if (at >= 0) {
            userInfo = authority.substring(0, at);
            hostPort = authority.substring(at + 1);
        }

        String hostRaw;
        Integer port = null;
        if (hostPort.startsWith("[")) {
            int close = hostPort.indexOf(']');
            if (close < 0) return null;
            hostRaw = hostPort.substring(0, close + 1);
            String after = hostPort.substring(close + 1);
            if (after.startsWith(":")) port = Strings.toIntOrNull(after.substring(1));
        } else {
            int colon = hostPort.lastIndexOf(':');
            if (colon >= 0) {
                String p = hostPort.substring(colon + 1);
                hostRaw = hostPort.substring(0, colon);
                if (!p.isEmpty()) {
                    port = Strings.toIntOrNull(p);
                    if (port == null) return null;
                }
            } else {
                hostRaw = hostPort;
            }
        }

        boolean percentEncoded = hostRaw.indexOf('%') >= 0;
        if (percentEncoded) hostRaw = percentDecode(hostRaw);
        // pontos "largos" usados em alguns alfabetos (。 ． ｡) são aceitos como separador
        hostRaw = hostRaw.replace('。', '.').replace('．', '.').replace('｡', '.');
        hostRaw = Strings.lower(Strings.trimEnd(hostRaw, '.'));
        if (hostRaw.isEmpty()) return null;
        for (int i = 0; i < hostRaw.length(); i++) {
            char c = hostRaw.charAt(i);
            if (Strings.isWhitespace(c) || c == '<' || c == '>' || c == '"') return null;
        }

        String asciiHost;
        String unicodeHost;
        boolean bracketed = hostRaw.startsWith("["); // IPv6
        if (bracketed) {
            asciiHost = hostRaw;
            unicodeHost = hostRaw;
        } else {
            try {
                asciiHost = Strings.lower(IDN.toASCII(hostRaw, IDN.ALLOW_UNASSIGNED));
            } catch (IllegalArgumentException e) {
                if (Strings.hasNonAscii(hostRaw)) return null;
                asciiHost = hostRaw;
            }
            try {
                unicodeHost = Strings.lower(IDN.toUnicode(asciiHost, IDN.ALLOW_UNASSIGNED));
            } catch (IllegalArgumentException e) {
                unicodeHost = hostRaw;
            }
            for (int i = 0; i < asciiHost.length(); i++) {
                char c = asciiHost.charAt(i);
                if (!(Character.isLetterOrDigit(c) || c == '-' || c == '.' || c == '_')) return null;
            }
        }

        String path = afterAuthority;
        String fragment = null;
        String query = null;
        int hash = path.indexOf('#');
        if (hash >= 0) {
            fragment = path.substring(hash + 1);
            path = path.substring(0, hash);
        }
        int qm = path.indexOf('?');
        if (qm >= 0) {
            query = path.substring(qm + 1);
            path = path.substring(0, qm);
        }

        DomainUtils.Ipv4 ipv4 = bracketed ? null : DomainUtils.parseIpv4(asciiHost);
        // sem esquema e sem ponto (ex.: "teste") não é um endereço
        if (schemeAssumed && asciiHost.indexOf('.') < 0 && ipv4 == null && !bracketed) return null;

        return new ParsedUrl(Strings.trim(rawInput), scheme, schemeAssumed, userInfo, asciiHost, unicodeHost,
                port, path, query, fragment, percentEncoded, ipv4);
    }

    /** Decodifica %xx como UTF-8 (e "+" como espaço), sem lançar erro em sequências inválidas. */
    public static String percentDecode(String s) {
        if (s.indexOf('%') < 0 && s.indexOf('+') < 0) return s;
        ByteArrayOutputStream bytes = new ByteArrayOutputStream(s.length());
        int i = 0;
        while (i < s.length()) {
            char c = s.charAt(i);
            if (c == '%' && i + 2 < s.length()) {
                int high = Character.digit(s.charAt(i + 1), 16);
                int low = Character.digit(s.charAt(i + 2), 16);
                if (high >= 0 && low >= 0) {
                    bytes.write(high * 16 + low);
                    i += 3;
                    continue;
                }
            }
            if (c == '+') {
                bytes.write(' ');
                i++;
                continue;
            }
            // copia o caractere inteiro (emojis ocupam duas posições na String)
            int length = Character.charCount(s.codePointAt(i));
            byte[] encoded = s.substring(i, i + length).getBytes(StandardCharsets.UTF_8);
            bytes.write(encoded, 0, encoded.length);
            i += length;
        }
        return new String(bytes.toByteArray(), StandardCharsets.UTF_8);
    }

    /** Pares chave=valor da query, com valores decodificados. */
    public static List<Param> queryParams(String query) {
        List<Param> out = new ArrayList<>();
        if (Strings.isNullOrEmpty(query)) return out;
        for (String item : Strings.splitNonEmpty(query, '&', ';')) {
            int eq = item.indexOf('=');
            if (eq < 0) {
                out.add(new Param(percentDecode(item), ""));
            } else {
                out.add(new Param(percentDecode(item.substring(0, eq)), percentDecode(item.substring(eq + 1))));
            }
        }
        return out;
    }
}
