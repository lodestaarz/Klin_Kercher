package com.example.klin_kercher.core.url;

import com.example.klin_kercher.core.Strings;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;

/**
 * Funções sobre nomes de domínio: domínio registrável (a parte que alguém compra),
 * domínios-pai e reconhecimento de endereços IP, inclusive os disfarçados.
 *
 * Não usamos a Public Suffix List completa (≈ 250 KB) para manter o app leve.
 * As listas abaixo cobrem os sufixos de dois níveis mais comuns no Brasil e no mundo,
 * além de plataformas onde cada subdomínio pertence a um dono diferente
 * (ex.: fulano.github.io não é do GitHub).
 */
public final class DomainUtils {

    private DomainUtils() {
    }

    /** Plataformas com subdomínios de terceiros (seção "private" da Public Suffix List). */
    private static final Set<String> PRIVATE_PLATFORM_SUFFIXES = Strings.setOf(
            "github.io", "gitlab.io", "blogspot.com", "blogspot.com.br", "herokuapp.com", "firebaseapp.com",
            "web.app", "netlify.app", "vercel.app", "pages.dev", "workers.dev", "appspot.com",
            "azurewebsites.net", "cloudfront.net", "s3.amazonaws.com", "wixsite.com", "weebly.com",
            "glitch.me", "repl.co", "replit.app", "ngrok.io", "ngrok-free.app", "ngrok.app",
            "000webhostapp.com", "wordpress.com", "godaddysites.com", "square.site", "myshopify.com",
            "duckdns.org", "no-ip.org", "ddns.net", "hopto.org", "zapto.org", "web.core.windows.net",
            "r2.dev", "onrender.com", "fly.dev", "surge.sh", "framer.app", "webflow.io", "carrd.co",
            "translate.goog", "ipfs.dweb.link", "trycloudflare.com");

    /** Sufixos de países com mais de um nível. Os de um nível (com, br, xyz…) são tratados automaticamente. */
    private static final Set<String> COUNTRY_SUFFIXES = Strings.setOf(
            // Brasil (registro.br)
            "com.br", "net.br", "org.br", "gov.br", "edu.br", "art.br", "blog.br", "app.br", "dev.br",
            "eco.br", "emp.br", "eng.br", "esp.br", "etc.br", "far.br", "flog.br", "ind.br", "inf.br",
            "jus.br", "leg.br", "log.br", "mil.br", "mp.br", "nom.br", "ong.br", "psi.br", "rec.br",
            "srv.br", "tec.br", "tmp.br", "tur.br", "tv.br", "vlog.br", "wiki.br", "adm.br", "adv.br",
            "arq.br", "bio.br", "cnt.br", "ecn.br", "fot.br", "fst.br", "jor.br", "lel.br", "med.br",
            "not.br", "odo.br", "ppg.br", "pro.br", "qsl.br", "slg.br", "trd.br", "vet.br", "zlg.br",
            "sp.gov.br", "rj.gov.br", "mg.gov.br", "rs.gov.br", "pr.gov.br", "sc.gov.br", "ba.gov.br",
            "pe.gov.br", "ce.gov.br", "go.gov.br", "df.gov.br", "es.gov.br", "pa.gov.br", "am.gov.br",
            // Outros países
            "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "ltd.uk", "plc.uk",
            "com.ar", "gob.ar", "com.mx", "gob.mx", "com.co", "com.pe", "com.uy", "com.py", "com.ve",
            "com.au", "net.au", "org.au", "co.nz", "co.jp", "ne.jp", "or.jp", "co.kr", "or.kr",
            "co.in", "net.in", "org.in", "com.cn", "net.cn", "org.cn", "com.hk", "com.tw", "com.sg",
            "com.my", "co.id", "co.th", "com.vn", "com.ph", "com.tr", "com.sa", "com.eg", "co.za",
            "co.il", "com.ua", "com.ru", "com.pt", "com.es", "co.ao", "co.mz");

    private static boolean isMultiLevelSuffix(String candidate) {
        return COUNTRY_SUFFIXES.contains(candidate) || PRIVATE_PLATFORM_SUFFIXES.contains(candidate);
    }

    /** Retorna o sufixo público do host (ex.: "com.br" para "www.nubank.com.br"). */
    public static String publicSuffix(String host) {
        List<String> labels = Strings.split(host, '.');
        // procura o sufixo mais longo conhecido
        for (int i = 1; i < labels.size(); i++) {
            String candidate = String.join(".", labels.subList(i, labels.size()));
            if (isMultiLevelSuffix(candidate)) return candidate;
        }
        return labels.get(labels.size() - 1);
    }

    /**
     * Domínio registrável: sufixo público + um rótulo.
     * "login.nubank.com.br" → "nubank.com.br"; "fulano.github.io" → "fulano.github.io".
     */
    public static String registrableDomain(String host) {
        if (host.isEmpty() || isIpLiteral(host)) return host;
        String suffix = publicSuffix(host);
        if (host.equals(suffix)) return host;
        String withoutSuffix = Strings.removeSuffix(host, "." + suffix);
        String label = Strings.substringAfterLast(withoutSuffix, '.');
        return label + "." + suffix;
    }

    /** O rótulo principal do domínio registrável ("nubank" em "app.nubank.com.br"). */
    public static String mainLabel(String host) {
        String reg = registrableDomain(host);
        if (isIpLiteral(reg)) return reg;
        return Strings.substringBefore(reg, '.');
    }

    /** Rótulos antes do domínio registrável ("login", "app" em "login.app.nubank.com.br"). */
    public static List<String> subdomainLabels(String host) {
        String reg = registrableDomain(host);
        if (host.equals(reg)) return Collections.emptyList();
        return Strings.splitNonEmpty(Strings.removeSuffix(host, "." + reg), '.');
    }

    /** Host e seus pais até o domínio registrável: a.b.site.com → [a.b.site.com, b.site.com, site.com]. */
    public static List<String> hostAndParents(String host) {
        List<String> out = new ArrayList<>();
        if (isIpLiteral(host)) {
            out.add(host);
            return out;
        }
        String reg = registrableDomain(host);
        String current = host;
        while (true) {
            out.add(current);
            int dot = current.indexOf('.');
            if (current.equals(reg) || dot < 0) break;
            current = current.substring(dot + 1);
        }
        return out;
    }

    /** true se host for igual a {@code domain} ou subdomínio dele. */
    public static boolean isSameOrSubdomain(String host, String domain) {
        return host.equals(domain) || host.endsWith("." + domain);
    }

    /** true para um site hospedado numa plataforma de terceiros (fulano.github.io, loja.web.app…). */
    public static boolean isPrivatePlatform(String host) {
        for (String suffix : PRIVATE_PLATFORM_SUFFIXES) {
            if (!host.equals(suffix) && isSameOrSubdomain(host, suffix)) return true;
        }
        return false;
    }

    public static boolean isIpLiteral(String host) {
        if (host.startsWith("[")) return true;
        Ipv4 ip = parseIpv4(host);
        return ip != null && ip.getCanonical().equals(host);
    }

    /** Resultado da leitura de um host como IPv4, segundo as regras dos navegadores (WHATWG URL). */
    public static final class Ipv4 {
        private final String canonical;
        private final boolean disguised;

        Ipv4(String canonical, boolean disguised) {
            this.canonical = canonical;
            this.disguised = disguised;
        }

        /** O endereço na forma normal: 192.168.0.1. */
        public String getCanonical() {
            return canonical;
        }

        /** true quando o endereço foi escrito de um jeito incomum para não ser reconhecido. */
        public boolean isDisguised() {
            return disguised;
        }
    }

    /**
     * Navegadores aceitam IPv4 em formatos estranhos, muito usados para disfarçar:
     * "3232235777" (decimal único), "0xC0A80001" (hexadecimal), "0300.0250.0.1" (octal),
     * "192.168.1" (partes faltando). Retorna null se o host não for um IPv4.
     */
    public static Ipv4 parseIpv4(String host) {
        if (host.isEmpty()) return null;
        List<String> parts = Strings.split(host, '.');
        if (parts.size() > 1 && parts.get(parts.size() - 1).isEmpty()) parts = parts.subList(0, parts.size() - 1);
        if (parts.isEmpty() || parts.size() > 4) return null;

        long[] numbers = new long[parts.size()];
        // percorre de trás para a frente: só é IPv4 se o último rótulo for numérico
        for (int i = parts.size() - 1; i >= 0; i--) {
            long n = parseIpv4Number(parts.get(i));
            if (n < 0) return null;
            numbers[i] = n;
        }

        boolean disguised = parts.size() != 4;
        for (int i = 0; i < parts.size(); i++) {
            if (!isPlainDecimal(parts.get(i))) disguised = true;
            if (i < numbers.length - 1 && numbers[i] > 255) return null;
        }
        long last = numbers[numbers.length - 1];
        long maxLast = 1L << (8 * (5 - numbers.length));
        if (last >= maxLast) return null;
        long value = last;
        for (int i = 0; i < numbers.length - 1; i++) value += numbers[i] << (8 * (3 - i));

        String canonical = ((value >> 24) & 0xFF) + "." + ((value >> 16) & 0xFF) + "."
                + ((value >> 8) & 0xFF) + "." + (value & 0xFF);
        return new Ipv4(canonical, disguised);
    }

    /** Número decimal comum, sem zeros à esquerda (que indicariam octal). */
    private static boolean isPlainDecimal(String part) {
        if (part.isEmpty()) return false;
        for (int i = 0; i < part.length(); i++) {
            if (!Character.isDigit(part.charAt(i))) return false;
        }
        return part.equals("0") || !part.startsWith("0");
    }

    /** Lê uma parte do IPv4 em decimal, hexadecimal (0x…) ou octal (0…). Retorna -1 se não for número. */
    private static long parseIpv4Number(String part) {
        if (part.isEmpty()) return -1;
        String s = part;
        int radix = 10;
        if (s.length() >= 2 && (s.startsWith("0x") || s.startsWith("0X"))) {
            s = s.substring(2);
            radix = 16;
            if (s.isEmpty()) return 0;
        } else if (s.length() >= 2 && s.startsWith("0")) {
            s = s.substring(1);
            radix = 8;
        }
        if (s.length() > 12) return -1;
        for (int i = 0; i < s.length(); i++) {
            if (Character.digit(s.charAt(i), radix) < 0) return -1; // recusa sinais (+, -) e letras
        }
        try {
            return Long.parseLong(s, radix);
        } catch (NumberFormatException e) {
            return -1;
        }
    }
}
