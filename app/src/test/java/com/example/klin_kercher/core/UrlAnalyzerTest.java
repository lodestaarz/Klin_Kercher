package com.example.klin_kercher.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.example.klin_kercher.core.url.DomainUtils;
import com.example.klin_kercher.core.url.ParsedUrl;
import com.example.klin_kercher.core.url.UrlAnalysis;
import com.example.klin_kercher.core.url.UrlAnalyzer;
import com.example.klin_kercher.core.url.UrlExtractor;
import com.example.klin_kercher.core.url.UrlParser;

import org.junit.Test;

import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

public class UrlAnalyzerTest {

    private final UrlAnalyzer analyzer = new UrlAnalyzer(sampleLookup());

    private static ThreatLookup sampleLookup() {
        Map<String, String> domains = new HashMap<>();
        domains.put("golpe-exemplo.test", "phishing");
        domains.put("1.2.3.4", null);
        Map<String, String> urls = new HashMap<>();
        urls.put("site-legitimo.com.br/pagina-invadida/boleto.php", "malware_download");
        return new InMemoryThreatLookup(domains, urls, null);
    }

    private UrlAnalysis analyze(String s) {
        return analyzer.analyze(s);
    }

    /** Códigos dos sinais encontrados no próprio link. */
    private static Set<String> codes(UrlAnalysis a) {
        Set<String> out = new HashSet<>();
        for (Finding f : a.getFindings()) out.add(f.getCode());
        return out;
    }

    /** Códigos dos sinais do link e de todos os destinos de redirecionamento. */
    private static Set<String> allCodes(UrlAnalysis a) {
        Set<String> out = codes(a);
        if (a.getRedirect() != null) out.addAll(allCodes(a.getRedirect()));
        return out;
    }

    private static Finding finding(UrlAnalysis a, String code) {
        for (Finding f : a.getFindings()) {
            if (f.getCode().equals(code)) return f;
        }
        throw new AssertionError("sinal " + code + " não encontrado em " + a.getFindings());
    }

    // ------------------------------------------------------------ sites legítimos

    @Test
    public void officialSitesHaveNoRisk() {
        for (String u : Arrays.asList(
                "https://www.nubank.com.br", "nubank.com.br/cartao", "https://www.itau.com.br/conta",
                "https://www.gov.br/receitafederal/pt-br", "https://meu.inss.gov.br", "https://www.google.com.br/search?q=nubank",
                "https://www.mercadolivre.com.br/ofertas", "https://www.bb.com.br", "https://www.caixa.gov.br",
                "https://www.amazon.de", "https://accounts.google.com/signin", "https://www.correios.com.br/rastreamento")) {
            UrlAnalysis r = analyze(u);
            assertEquals(u + " → " + r.getFindings(), Verdict.SEM_SINAIS, r.getVerdict());
        }
    }

    @Test
    public void ordinarySitesHaveNoRisk() {
        for (String u : Arrays.asList(
                "https://pt.wikipedia.org/wiki/Brasil", "https://g1.globo.com", "https://www.uol.com.br",
                "https://github.com/user/repo", "https://www.estadao.com.br/economia/nubank-lucro-trimestre",
                "https://pão.com.br", "https://cloud.com", "https://twister.com.br", "https://finance.yahoo.com",
                "https://americana-imoveis.com.br", "https://www.amazonas.am.gov.br")) {
            UrlAnalysis r = analyze(u);
            assertEquals(u + " → " + r.getFindings(), Verdict.SEM_SINAIS, r.getVerdict());
        }
    }

    @Test
    public void officialDomainIsRecognized() {
        UrlAnalysis r = analyze("https://app.nubank.com.br/login");
        assertEquals("Nubank", r.getOfficialBrand());
        assertTrue(codes(r).contains("OFFICIAL_DOMAIN"));
    }

    // ------------------------------------------------------------ lista local

    @Test
    public void blocklistMatchesDomainAndSubdomain() {
        assertEquals(Verdict.PERIGOSO, analyze("http://golpe-exemplo.test").getVerdict());
        UrlAnalysis sub = analyze("https://login.seguro.golpe-exemplo.test/entrar");
        assertEquals(Verdict.PERIGOSO, sub.getVerdict());
        assertTrue(codes(sub).contains("BLOCKLIST"));
    }

    @Test
    public void blocklistMatchesExactUrlIgnoringScheme() {
        UrlAnalysis r = analyze("https://site-legitimo.com.br/pagina-invadida/boleto.php");
        assertTrue(codes(r).contains("BLOCKLIST"));
        assertFalse(codes(analyze("https://site-legitimo.com.br/")).contains("BLOCKLIST"));
    }

    @Test
    public void blocklistMatchesDisguisedIp() {
        // 16909060 = 1.2.3.4
        UrlAnalysis r = analyze("http://16909060/painel");
        assertTrue(codes(r).containsAll(Arrays.asList("BLOCKLIST", "IP_DISGUISED")));
    }

    // ------------------------------------------------------------ marcas

    @Test
    public void typoOfBrandIsDangerous() {
        UrlAnalysis r = analyze("https://nubnak.com.br");
        assertEquals(Verdict.PERIGOSO, r.getVerdict());
        assertTrue(codes(r).contains("BRAND_TYPO"));
    }

    @Test
    public void leetSpeakIsDetected() {
        for (String u : Arrays.asList("http://g00gle.com", "https://paypa1.com/login", "1tau-cartao.com")) {
            UrlAnalysis r = analyze(u);
            assertEquals(u, Verdict.PERIGOSO, r.getVerdict());
            assertTrue(u + " " + codes(r), codes(r).contains("BRAND_LEET"));
        }
    }

    @Test
    public void brandInsideOtherDomain() {
        UrlAnalysis r = analyze("https://nubank-seguranca.xyz/atualizar");
        assertEquals(Verdict.PERIGOSO, r.getVerdict());
        assertTrue(codes(r).contains("BRAND_IN_HOST"));
        assertTrue(finding(r, "BRAND_IN_HOST").getDetail().contains("seguranca"));
    }

    @Test
    public void officialDomainUsedAsSubdomain() {
        UrlAnalysis r = analyze("https://mercadolivre.com.br.ofertas.shop/produto");
        assertEquals(Verdict.PERIGOSO, r.getVerdict());
        assertTrue(codes(r).contains("BRAND_OFFICIAL_AS_SUBDOMAIN"));
    }

    @Test
    public void brandOnFreeHostingPlatform() {
        UrlAnalysis r = analyze("https://nubank-app.github.io/");
        assertEquals(Verdict.PERIGOSO, r.getVerdict());
    }

    @Test
    public void cyrillicHomograph() {
        // "nubank" com o "a" cirílico (U+0430) no lugar do latino
        String fake = "https://nubаnk.com.br";
        UrlAnalysis r = analyze(fake);
        assertEquals(Verdict.PERIGOSO, r.getVerdict());
        assertTrue(codes(r).contains("HOMOGRAPH"));
        // mesmo vindo em punycode
        ParsedUrl p = UrlParser.parse(fake);
        assertNotNull(p);
        assertTrue(p.getHost().startsWith("xn--"));
        assertTrue(codes(analyze("https://" + p.getHost())).contains("HOMOGRAPH"));
    }

    @Test
    public void allCyrillicLookalike() {
        // "apple" escrito só com letras cirílicas (а, р, р, ӏ, е)
        UrlAnalysis r = analyze("https://аррӏе.com");
        assertEquals(Verdict.PERIGOSO, r.getVerdict());
    }

    @Test
    public void mixedScripts() {
        // "loja-ofertas" com um alfa grego (U+03B1) no lugar do último "a" de "loja"
        UrlAnalysis r = analyze("https://lojα-ofertas.com");
        assertTrue(codes(r).toString(), codes(r).contains("MIXED_SCRIPTS"));
    }

    @Test
    public void weakBrandAloneIsOnlySuspicious() {
        UrlAnalysis r = analyze("https://caixa-ofertas-loja.com.br");
        assertTrue(codes(r).contains("BRAND_IN_HOST"));
        UrlAnalysis alert = analyze("https://caixa-desbloqueio.com");
        assertEquals(Verdict.PERIGOSO, alert.getVerdict());
    }

    // ------------------------------------------------------------ truques

    @Test
    public void atSignTrick() {
        UrlAnalysis r = analyze("https://www.bb.com.br@golpe.example.com/login");
        assertEquals(Verdict.PERIGOSO, r.getVerdict());
        assertTrue(codes(r).contains("AT_TRICK"));
        assertEquals("golpe.example.com", r.getParsed().getHost());
    }

    @Test
    public void disguisedIpFormats() {
        for (String h : Arrays.asList("3232235777", "0xC0A80101", "0300.0250.1.1", "192.168.257")) {
            DomainUtils.Ipv4 ip = DomainUtils.parseIpv4(Strings.lower(h));
            assertNotNull(h, ip);
            assertTrue(h, ip.isDisguised());
            assertEquals(h, "192.168.1.1", ip.getCanonical());
        }
        assertFalse(DomainUtils.parseIpv4("192.168.1.1").isDisguised());
        assertNull(DomainUtils.parseIpv4("example.com"));
        assertEquals(Verdict.PERIGOSO, analyze("http://0xC0A80101/").getVerdict());
    }

    @Test
    public void plainIpIsSuspicious() {
        UrlAnalysis r = analyze("http://45.67.89.10/fatura");
        assertTrue(codes(r).contains("IP_HOST"));
        assertNotEquals(Verdict.SEM_SINAIS, r.getVerdict());
    }

    @Test
    public void shortenerIsSuspicious() {
        UrlAnalysis r = analyze("https://bit.ly/3xYzAbc");
        assertEquals(Verdict.SUSPEITO, r.getVerdict());
        assertTrue(codes(r).contains("SHORTENER"));
    }

    @Test
    public void apkDownloadIsDangerous() {
        assertTrue(codes(analyze("https://atualizacao-app.com/Banco.apk")).contains("EXECUTABLE_DOWNLOAD"));
        assertTrue(codes(analyze("https://site.com/download.php?arquivo=app.apk")).contains("EXECUTABLE_DOWNLOAD"));
        assertEquals(Verdict.PERIGOSO, analyze("http://45.67.89.10/app.apk").getVerdict());
    }

    @Test
    public void nonWebSchemes() {
        assertEquals(Verdict.PERIGOSO, analyze("javascript:alert(document.cookie)").getVerdict());
        assertEquals(Verdict.PERIGOSO, analyze("data:text/html;base64,PHNjcmlwdD4=").getVerdict());
    }

    @Test
    public void freeTld() {
        assertTrue(codes(analyze("http://premio-pix.tk")).contains("FREE_TLD"));
    }

    @Test
    public void manyHyphensCountsOnlyVisibleOnes() {
        assertTrue(codes(analyze("https://a-b-c-d.com")).contains("MANY_HYPHENS"));
        // "pão" vira "xn--po-sia" por dentro; esses hífens não aparecem para o usuário
        UrlAnalysis accented = analyze("http://pão.com.br");
        assertFalse(codes(accented).contains("MANY_HYPHENS"));
        assertEquals(Verdict.SEM_SINAIS, accented.getVerdict());
    }

    // ------------------------------------------------------------ redirecionamentos

    @Test
    public void googleRedirectAnalyzesDestination() {
        UrlAnalysis r = analyze("https://www.google.com/url?q=https://nubank-seguranca.xyz/login&sa=D");
        assertNotNull(r.getRedirect());
        assertEquals("nubank-seguranca.xyz", r.getRedirect().getParsed().getHost());
        assertEquals(Verdict.PERIGOSO, r.getVerdict());
        assertTrue(codes(r).contains("REDIRECT_VIA_TRUSTED"));
    }

    @Test
    public void encodedAndNestedRedirect() {
        String inner = "https%3A%2F%2Fl.facebook.com%2Fl.php%3Fu%3Dhttps%253A%252F%252Fg00gle.com%252F";
        UrlAnalysis r = analyze("https://www.google.com/url?q=" + inner);
        assertEquals(Verdict.PERIGOSO, r.getVerdict());
        assertTrue(allCodes(r).contains("BRAND_LEET"));
    }

    @Test
    public void redirectToOfficialSiteIsFine() {
        UrlAnalysis r = analyze("https://www.google.com/url?q=https://www.nubank.com.br/");
        assertEquals(Verdict.SEM_SINAIS, r.getVerdict());
    }

    // ------------------------------------------------------------ leitura e extração

    @Test
    public void parserHandlesOddInput() {
        ParsedUrl p = UrlParser.parse("  HTTPS://WWW.Nubank.com.br.:443/a?b=1#c ");
        assertNotNull(p);
        assertEquals("www.nubank.com.br", p.getHost());
        assertEquals(Integer.valueOf(443), p.getPort());
        assertEquals("/a", p.getPath());
        assertEquals("b=1", p.getQuery());
        assertNull(UrlParser.parse("isto não é um link"));
        assertNull(UrlParser.parse("mailto:alguem@exemplo.com"));
        assertEquals("exemplo.com", UrlParser.parse("https:\\\\exemplo.com\\x").getHost());
    }

    @Test
    public void percentDecodeHandlesOddInput() {
        assertEquals("a b", UrlParser.percentDecode("a%20b"));
        assertEquals("a b", UrlParser.percentDecode("a+b"));
        assertEquals("pão", UrlParser.percentDecode("p%C3%A3o"));
        // sequências inválidas ficam como estão
        assertEquals("100%", UrlParser.percentDecode("100%"));
        assertEquals("%zz", UrlParser.percentDecode("%zz"));
        assertEquals("%-1", UrlParser.percentDecode("%-1"));
        // caracteres fora do plano básico (um emoji) passam inteiros
        assertEquals("ok 😀", UrlParser.percentDecode("ok+😀"));
    }

    @Test
    public void registrableDomain() {
        assertEquals("nubank.com.br", DomainUtils.registrableDomain("a.b.nubank.com.br"));
        assertEquals("fulano.github.io", DomainUtils.registrableDomain("www.fulano.github.io"));
        assertEquals("exemplo.co.uk", DomainUtils.registrableDomain("loja.exemplo.co.uk"));
        assertEquals(Arrays.asList("a.b.site.com", "b.site.com", "site.com"), DomainUtils.hostAndParents("a.b.site.com"));
    }

    @Test
    public void extractsLinksFromMessage() {
        String msg = "Seu pacote foi TAXADO! Pague em https://correios-taxa.com/pagar?id=9 (prazo hoje). "
                + "Dúvidas: www.exemplo.com.br ou fale com suporte@empresa.com. Veja também nubank-seguranca.xyz.";
        assertEquals(
                Arrays.asList("https://correios-taxa.com/pagar?id=9", "www.exemplo.com.br", "nubank-seguranca.xyz"),
                UrlExtractor.extract(msg));
    }

    @Test
    public void extractorDropsTrailingPunctuation() {
        assertEquals(Arrays.asList("https://exemplo.com/a"), UrlExtractor.extract("(veja https://exemplo.com/a.)"));
        assertEquals(Arrays.asList("https://pt.wikipedia.org/wiki/Brasil_(desambiguação)"),
                UrlExtractor.extract("Leia https://pt.wikipedia.org/wiki/Brasil_(desambiguação)."));
        assertEquals(Arrays.asList("http://golpe.example.com/x"), UrlExtractor.extract("hxxp://golpe.example.com/x"));
    }

    @Test
    public void osaDistance() {
        assertEquals(1, UrlAnalyzer.osaDistance("nubnak", "nubank"));
        assertEquals(1, UrlAnalyzer.osaDistance("gogle", "google"));
        assertEquals(0, UrlAnalyzer.osaDistance("abc", "abc"));
        assertEquals(3, UrlAnalyzer.osaDistance("abc", "xyz"));
    }
}
