package com.example.klin_kercher.core.url;

import com.example.klin_kercher.core.Strings;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Endereço já separado em partes. É criado por {@link UrlParser#parse(String)}.
 *
 * {@link #getHost()} fica sempre em ASCII minúsculo (punycode, se for internacional);
 * {@link #getUnicodeHost()} é como o usuário veria no navegador.
 */
public final class ParsedUrl {

    private final String original;
    private final String scheme;
    private final boolean schemeAssumed;
    private final String userInfo;
    private final String host;
    private final String unicodeHost;
    private final Integer port;
    private final String path;
    private final String query;
    private final String fragment;
    private final boolean hostWasPercentEncoded;
    private final DomainUtils.Ipv4 ipv4;

    ParsedUrl(String original, String scheme, boolean schemeAssumed, String userInfo, String host,
              String unicodeHost, Integer port, String path, String query, String fragment,
              boolean hostWasPercentEncoded, DomainUtils.Ipv4 ipv4) {
        this.original = original;
        this.scheme = scheme;
        this.schemeAssumed = schemeAssumed;
        this.userInfo = userInfo;
        this.host = host;
        this.unicodeHost = unicodeHost;
        this.port = port;
        this.path = path;
        this.query = query;
        this.fragment = fragment;
        this.hostWasPercentEncoded = hostWasPercentEncoded;
        this.ipv4 = ipv4;
    }

    /** O texto recebido, sem espaços nas pontas. */
    public String getOriginal() {
        return original;
    }

    public String getScheme() {
        return scheme;
    }

    /** true quando o texto não trazia "http://" e o esquema foi presumido. */
    public boolean isSchemeAssumed() {
        return schemeAssumed;
    }

    /** O que vem antes do "@" no endereço; null se não houver. */
    public String getUserInfo() {
        return userInfo;
    }

    public String getHost() {
        return host;
    }

    public String getUnicodeHost() {
        return unicodeHost;
    }

    /** null quando o endereço não informa a porta. */
    public Integer getPort() {
        return port;
    }

    public String getPath() {
        return path;
    }

    /** O que vem depois do "?"; null se não houver. */
    public String getQuery() {
        return query;
    }

    /** O que vem depois do "#"; null se não houver. */
    public String getFragment() {
        return fragment;
    }

    /** O host continha %xx (codificação usada para esconder o nome). */
    public boolean isHostPercentEncoded() {
        return hostWasPercentEncoded;
    }

    /** Preenchido quando o host é um IPv4 (em qualquer formato); senão, null. */
    public DomainUtils.Ipv4 getIpv4() {
        return ipv4;
    }

    public boolean isIpv6() {
        return host.startsWith("[");
    }

    /** Host usado nas consultas: IPs disfarçados viram a forma normal (192.168.0.1). */
    public String getCanonicalHost() {
        return ipv4 != null ? ipv4.getCanonical() : host;
    }

    public String getRegistrableDomain() {
        return DomainUtils.registrableDomain(getCanonicalHost());
    }

    /** Endereço normalizado, mostrado na tela. */
    public String display() {
        StringBuilder sb = new StringBuilder();
        sb.append(scheme).append("://").append(unicodeHost);
        if (port != null) sb.append(':').append(port);
        sb.append(path.isEmpty() ? "/" : path);
        if (!Strings.isNullOrEmpty(query)) sb.append('?').append(query);
        return sb.toString();
    }

    /**
     * Chaves usadas para comparar com listas de endereços (URLhaus, OpenPhish).
     * Ignoram o esquema (http/https), o fragmento (#) e a barra final.
     */
    public List<String> lookupKeys() {
        String hostPort = getCanonicalHost() + (port != null ? ":" + port : "");
        String p = path.isEmpty() ? "/" : path;
        String q = Strings.isNullOrEmpty(query) ? "" : "?" + query;
        Set<String> keys = new LinkedHashSet<>();
        keys.add(hostPort + p + q);
        if (!p.equals("/")) {
            String altPath = p.endsWith("/") ? p.substring(0, p.length() - 1) : p + "/";
            keys.add(hostPort + altPath + q);
        }
        return new ArrayList<>(keys);
    }
}
