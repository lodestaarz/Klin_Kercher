package com.example.klin_kercher.core.url;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Cerca de 60 marcas, com foco em bancos, governo e serviços muito usados no Brasil.
 * Para incluir outra marca, basta acrescentar um item em {@link #BRANDS}.
 */
public final class BrandCatalog {

    private BrandCatalog() {
    }

    public static final List<Brand> BRANDS = Collections.unmodifiableList(Arrays.asList(
            // ---------- Bancos e pagamentos ----------
            Brand.named("Nubank", "nubank.com.br", "nu.com.br", "nubank.com", "nu.com.mx", "nu.com.co")
                    .keywords("nubank").typos("nubank").build(),
            Brand.named("Itaú", "itau.com.br", "itau.com", "itaucard.com.br", "itaupersonnalite.com.br",
                    "itaucultural.org.br", "itausa.com.br", "itaubba.com", "itau.cl", "itauunibanco.com.br",
                    "iti.itau").keywords("itau").typos("itaucard", "itauunibanco").build(),
            Brand.named("Bradesco", "bradesco.com.br", "bradesco", "bradescocartoes.com.br", "bradescoseguros.com.br",
                    "next.me", "bradescard.com.br", "bradescosaude.com.br", "bradescoprevidencia.com.br")
                    .keywords("bradesco", "bradescard").typos("bradesco").build(),
            Brand.named("Santander", "santander.com.br", "santander.com", "santandernet.com.br",
                    "santanderbrasil.com.br").keywords("santander").typos("santander").build(),
            Brand.named("Banco do Brasil", "bb.com.br", "bancodobrasil.com.br").keywords("bancodobrasil")
                    .tokens("bb").typos("bancodobrasil").build(),
            Brand.named("Caixa", "caixa.gov.br", "caixa.com.br")
                    .keywords("caixa", "caixatem", "caixaeconomica", "fgts").typos("caixaeconomica")
                    .excludes("caixadesom", "caixapostal", "caixasdesom", "caixadagua", "caixas").weak().build(),
            Brand.named("Banco Inter", "bancointer.com.br", "inter.co").keywords("bancointer").typos("bancointer")
                    .build(),
            Brand.named("C6 Bank", "c6bank.com.br", "c6bank.com").keywords("c6bank").typos("c6bank").build(),
            Brand.named("Banco Pan", "bancopan.com.br").keywords("bancopan").typos("bancopan").build(),
            Brand.named("Sicredi", "sicredi.com.br").keywords("sicredi").typos("sicredi").build(),
            Brand.named("Sicoob", "sicoob.com.br").keywords("sicoob").typos("sicoob").build(),
            Brand.named("Banrisul", "banrisul.com.br").keywords("banrisul").typos("banrisul").build(),
            Brand.named("BTG Pactual", "btgpactual.com", "btgpactual.com.br").keywords("btgpactual")
                    .typos("btgpactual").build(),
            Brand.named("XP Investimentos", "xpi.com.br", "xpinc.com").keywords("xpinvestimentos")
                    .typos("xpinvestimentos").build(),
            Brand.named("Neon", "neon.com.br").keywords("banconeon").typos("banconeon").build(),
            Brand.named("Banco Original", "original.com.br").keywords("bancooriginal").typos("bancooriginal").build(),
            Brand.named("PicPay", "picpay.com", "picpay.com.br").keywords("picpay").typos("picpay").build(),
            Brand.named("Mercado Pago", "mercadopago.com.br", "mercadopago.com").keywords("mercadopago")
                    .typos("mercadopago").build(),
            Brand.named("PagBank / PagSeguro", "pagbank.com.br", "pagseguro.com.br", "pagseguro.uol.com.br",
                    "uol.com.br").keywords("pagseguro", "pagbank").typos("pagseguro", "pagbank").build(),
            Brand.named("Serasa", "serasa.com.br", "serasaexperian.com.br", "serasaconsumidor.com.br")
                    .keywords("serasa").typos("serasa").build(),

            // ---------- Governo ----------
            Brand.named("Governo Federal (gov.br)", "gov.br")
                    .keywords("govbr", "receitafederal", "meuinss", "cnhdigital", "cpfregular", "restituicao")
                    .tokens("inss").typos("receitafederal").build(),
            Brand.named("DETRAN", "gov.br").keywords("detran").weak().build(),
            Brand.named("Correios", "correios.com.br").keywords("correios").typos("correios").build(),

            // ---------- Compras ----------
            Brand.named("Mercado Livre", "mercadolivre.com.br", "mercadolivre.com", "mercadolibre.com", "mlstatic.com")
                    .keywords("mercadolivre", "mercadolibre").typos("mercadolivre", "mercadolibre").build(),
            Brand.named("Magazine Luiza", "magazineluiza.com.br", "magalu.com", "magalu.com.br")
                    .keywords("magazineluiza", "magalu").typos("magazineluiza", "magalu").build(),
            Brand.named("Americanas", "americanas.com.br", "americanas.com").keywords("americanas")
                    .typos("americanas").build(),
            Brand.named("Casas Bahia", "casasbahia.com.br").keywords("casasbahia").typos("casasbahia").build(),
            Brand.named("Shopee", "shopee.com.br", "shopee.com", "shopee.sg").keywords("shopee").typos("shopee")
                    .global().build(),
            Brand.named("Amazon", "amazon.com.br", "amazon.com", "amazonaws.com", "amazon.dev", "media-amazon.com",
                    "a2z.com", "amazontrust.com", "amazon.jobs", "amazonvideo.com").keywords("amazon")
                    .typos("amazon").excludes("amazonas", "amazonia").global().build(),
            Brand.named("AliExpress", "aliexpress.com", "aliexpress.us", "alibaba.com").keywords("aliexpress")
                    .typos("aliexpress").global().build(),
            Brand.named("Shein", "shein.com", "shein.com.br").keywords("shein").global().build(),
            Brand.named("Temu", "temu.com").tokens("temu").global().build(),
            Brand.named("OLX", "olx.com.br", "olx.com").tokens("olx").global().build(),
            Brand.named("iFood", "ifood.com.br").keywords("ifood").build(),

            // ---------- Serviços e redes sociais ----------
            Brand.named("Uber", "uber.com").tokens("uber").global().weak().build(),
            Brand.named("Netflix", "netflix.com", "nflxext.com", "nflximg.net").keywords("netflix").typos("netflix")
                    .global().build(),
            Brand.named("Spotify", "spotify.com", "scdn.co", "spotifycdn.com").keywords("spotify").typos("spotify")
                    .global().build(),
            Brand.named("WhatsApp", "whatsapp.com", "whatsapp.net", "wa.me").keywords("whatsapp").typos("whatsapp")
                    .global().build(),
            Brand.named("Instagram", "instagram.com", "cdninstagram.com").keywords("instagram").typos("instagram")
                    .global().build(),
            Brand.named("Facebook / Meta", "facebook.com", "fb.com", "fb.me", "meta.com", "messenger.com",
                    "fbcdn.net", "facebookmail.com").keywords("facebook").typos("facebook").global().build(),
            Brand.named("Google", "google.com", "google.com.br", "gmail.com", "googleusercontent.com",
                    "googleapis.com", "gstatic.com", "goo.gl", "g.co", "withgoogle.com", "google",
                    "googlesyndication.com", "googletagmanager.com", "google-analytics.com", "googlevideo.com",
                    "googleadservices.com", "googleblog.com", "googlesource.com", "doubleclick.net")
                    .keywords("google", "gmail").typos("google").global().build(),
            Brand.named("YouTube", "youtube.com", "youtu.be", "ytimg.com").keywords("youtube").typos("youtube")
                    .global().build(),
            Brand.named("Microsoft", "microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com",
                    "office365.com", "sharepoint.com", "onedrive.com", "1drv.ms", "hotmail.com", "windows.com",
                    "azure.com", "msn.com", "bing.com", "xbox.com", "microsoftstore.com", "office.net", "skype.com",
                    "windowsupdate.com")
                    .keywords("microsoft", "outlook", "hotmail", "office365", "onedrive", "sharepoint")
                    .typos("microsoft", "outlook", "hotmail").global().build(),
            Brand.named("Apple", "apple.com", "icloud.com", "apple.news", "mzstatic.com")
                    .keywords("appleid", "icloud", "apple").typos("icloud").excludes("pineapple", "applebee")
                    .global().weak().build(),
            Brand.named("PayPal", "paypal.com", "paypal.me", "paypalobjects.com").keywords("paypal").typos("paypal")
                    .global().build(),
            Brand.named("Steam", "steampowered.com", "steamcommunity.com", "steamstatic.com", "steamgames.com")
                    .keywords("steampowered", "steamcommunity").typos("steampowered", "steamcommunity").build(),
            Brand.named("TikTok", "tiktok.com", "tiktokcdn.com", "tiktokv.com").keywords("tiktok").typos("tiktok")
                    .global().build(),
            Brand.named("LinkedIn", "linkedin.com", "lnkd.in", "licdn.com").keywords("linkedin").typos("linkedin")
                    .global().build(),
            Brand.named("X / Twitter", "x.com", "twitter.com", "t.co", "twimg.com").keywords("twitter")
                    .typos("twitter").global().build(),
            Brand.named("Telegram", "telegram.org", "t.me", "telegram.me", "telegra.ph").keywords("telegram")
                    .typos("telegram").build(),
            Brand.named("Discord", "discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media")
                    .keywords("discord").typos("discord").build(),
            Brand.named("Dropbox", "dropbox.com", "dropboxusercontent.com", "db.tt").keywords("dropbox")
                    .typos("dropbox").build(),
            Brand.named("DocuSign", "docusign.com", "docusign.net").keywords("docusign").typos("docusign").build(),

            // ---------- Telefonia ----------
            Brand.named("Claro", "claro.com.br").tokens("claro").weak().build(),
            Brand.named("Vivo", "vivo.com.br").tokens("vivo").weak().build(),
            Brand.named("TIM", "tim.com.br", "tim.it").tokens("tim").weak().build(),

            // ---------- Criptomoedas ----------
            Brand.named("Binance", "binance.com", "binance.us").keywords("binance").typos("binance").global().build(),
            Brand.named("Coinbase", "coinbase.com").keywords("coinbase").typos("coinbase").global().build(),
            Brand.named("Mercado Bitcoin", "mercadobitcoin.com.br").keywords("mercadobitcoin")
                    .typos("mercadobitcoin").build()
    ));

    /** Todos os nomes oficiais (rótulo principal), usados para não confundir uma marca com outra. */
    public static final Set<String> ALL_OFFICIAL_LABELS = allOfficialLabels();

    private static Set<String> allOfficialLabels() {
        Set<String> labels = new HashSet<>();
        for (Brand b : BRANDS) labels.addAll(b.getOfficialLabels());
        return Collections.unmodifiableSet(labels);
    }

    /** Marca dona do host, se ele for um domínio oficial; senão, null. */
    public static Brand officialBrandFor(String host) {
        for (Brand b : BRANDS) {
            if (b.isOfficialHost(host)) return b;
        }
        return null;
    }
}
