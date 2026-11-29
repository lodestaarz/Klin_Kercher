package com.example.klin_kercher.core.url;

import java.text.Normalizer;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * Letras que se parecem com as nossas. Golpistas registram domínios como "nubаnk.com"
 * com um "а" cirílico, que na tela é idêntico ao "a" latino.
 *
 * As letras estrangeiras estão escritas pelo código Unicode justamente porque,
 * no editor, não daria para distingui-las das latinas.
 */
public final class Confusables {

    private Confusables() {
    }

    /** Caracteres de outros alfabetos → letra latina parecida. */
    private static final Map<Character, Character> MAP = new HashMap<>();

    static {
        // Cirílico
        put('а', 'a'); // а
        put('в', 'b'); // в
        put('е', 'e'); // е
        put('ё', 'e'); // ё
        put('о', 'o'); // о
        put('р', 'p'); // р
        put('с', 'c'); // с
        put('у', 'y'); // у
        put('х', 'x'); // х
        put('к', 'k'); // к
        put('м', 'm'); // м
        put('н', 'h'); // н
        put('т', 't'); // т
        put('і', 'i'); // і
        put('ї', 'i'); // ї
        put('ј', 'j'); // ј
        put('ѕ', 's'); // ѕ
        put('һ', 'h'); // һ
        put('ԁ', 'd'); // ԁ
        put('ԛ', 'q'); // ԛ
        put('ԝ', 'w'); // ԝ
        put('ӏ', 'l'); // ӏ
        put('ү', 'y'); // ү
        put('ѵ', 'v'); // ѵ
        // Armênio
        put('ց', 'g'); // ց
        put('ո', 'n'); // ո
        put('ս', 'u'); // ս
        put('օ', 'o'); // օ
        put('հ', 'h'); // հ
        // Grego
        put('α', 'a'); // α
        put('β', 'b'); // β
        put('ε', 'e'); // ε
        put('η', 'n'); // η
        put('ι', 'i'); // ι
        put('κ', 'k'); // κ
        put('ν', 'v'); // ν
        put('ο', 'o'); // ο
        put('ρ', 'p'); // ρ
        put('τ', 't'); // τ
        put('υ', 'u'); // υ
        put('χ', 'x'); // χ
        put('ϲ', 'c'); // ϲ
        put('ω', 'w'); // ω
        put('γ', 'y'); // γ
        // Latim estendido que não se decompõe com NFKD
        put('ɡ', 'g'); // ɡ
        put('ı', 'i'); // ı
        put('ł', 'l'); // ł
        put('ɑ', 'a'); // ɑ
        put('ø', 'o'); // ø
        put('đ', 'd'); // đ
        put('ħ', 'h'); // ħ
        put('ŀ', 'l'); // ŀ
        put('ƅ', 'b'); // ƅ
        put('ɩ', 'i'); // ɩ
        put('ʟ', 'l'); // ʟ
        put('ɢ', 'g'); // ɢ
        put('ʜ', 'h'); // ʜ
        put('ꞵ', 'b'); // ꞵ
        put('ß', 's'); // ß
    }

    private static void put(char lookalike, char latin) {
        MAP.put(lookalike, latin);
    }

    /**
     * Converte para a "silhueta" latina: remove acentos (ã → a), converte letras largas
     * (ｇｏｏｇｌｅ → google) e troca letras de outros alfabetos pelas latinas parecidas.
     */
    public static String latinSkeleton(String s) {
        String decomposed = Normalizer.normalize(s, Normalizer.Form.NFKD);
        StringBuilder sb = new StringBuilder(decomposed.length());
        for (int i = 0; i < decomposed.length(); i++) {
            char ch = decomposed.charAt(i);
            int type = Character.getType(ch);
            if (type == Character.NON_SPACING_MARK || type == Character.COMBINING_SPACING_MARK
                    || type == Character.ENCLOSING_MARK) {
                continue; // acento solto, separado da letra pela normalização
            }
            char lower = Character.toLowerCase(ch);
            Character latin = MAP.get(lower);
            sb.append(latin != null ? latin : lower);
        }
        return sb.toString();
    }

    /**
     * Variações de "leet" (números e símbolos no lugar de letras): g00gle → google, paypa1 → paypal.
     * O "1" pode ser "l" ou "i", então devolvemos as duas versões. O texto original não entra na lista.
     */
    public static Set<String> leetVariants(String s) {
        StringBuilder base = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            base.append(leetToLetter(s.charAt(i)));
        }
        String b = base.toString();
        Set<String> out = new LinkedHashSet<>();
        for (String v : new String[]{b.replace('1', 'l'), b.replace('1', 'i')}) {
            out.add(v);
            out.add(v.replace("rn", "m").replace("vv", "w"));
        }
        out.remove(s);
        return out;
    }

    private static char leetToLetter(char c) {
        switch (c) {
            case '0': return 'o';
            case '3': return 'e';
            case '4': return 'a';
            case '5': return 's';
            case '7': return 't';
            case '8': return 'b';
            case '@': return 'a';
            case '$': return 's';
            case '|': return 'l';
            default: return c;
        }
    }

    /** Alfabetos usados num texto (ignora números, hífen e pontuação). */
    public static Set<Character.UnicodeScript> scripts(String s) {
        Set<Character.UnicodeScript> out = new HashSet<>();
        int i = 0;
        while (i < s.length()) {
            int cp = s.codePointAt(i);
            Character.UnicodeScript sc = Character.UnicodeScript.of(cp);
            if (sc != Character.UnicodeScript.COMMON && sc != Character.UnicodeScript.INHERITED) out.add(sc);
            i += Character.charCount(cp);
        }
        return out;
    }
}
