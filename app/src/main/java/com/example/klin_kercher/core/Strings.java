package com.example.klin_kercher.core;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Funções de texto usadas pelos analisadores.
 *
 * Ficam aqui, e não espalhadas pelo código, por dois motivos:
 *  - o {@code String.trim()} do Java só remove caracteres até o espaço comum; golpes usam
 *    espaços "invisíveis" (como o espaço sem quebra), então aqui o corte considera todo
 *    espaço em branco do Unicode;
 *  - o {@code String.split()} do Java descarta pedaços vazios no fim ("a.b." vira [a, b]),
 *    e a análise de endereços precisa deles ([a, b, ""]).
 */
public final class Strings {

    private Strings() {
    }

    /** true para qualquer espaço em branco do Unicode, inclusive o espaço sem quebra. */
    public static boolean isWhitespace(char c) {
        return Character.isWhitespace(c) || Character.isSpaceChar(c);
    }

    public static boolean isNullOrEmpty(String s) {
        return s == null || s.isEmpty();
    }

    public static boolean isBlank(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (!isWhitespace(s.charAt(i))) return false;
        }
        return true;
    }

    public static boolean isNullOrBlank(String s) {
        return s == null || isBlank(s);
    }

    /** Minúsculas sem depender do idioma do aparelho (em turco, "I" viraria "ı"). */
    public static String lower(String s) {
        return s.toLowerCase(Locale.ROOT);
    }

    // ------------------------------------------------------------------ cortes

    /** Remove espaços em branco do começo e do fim. */
    public static String trim(String s) {
        int start = 0;
        int end = s.length();
        while (start < end && isWhitespace(s.charAt(start))) start++;
        while (end > start && isWhitespace(s.charAt(end - 1))) end--;
        return s.substring(start, end);
    }

    /** Remove do começo e do fim os caracteres informados. */
    public static String trim(String s, char... chars) {
        return trimEnd(trimStart(s, chars), chars);
    }

    public static String trimStart(String s, char... chars) {
        int start = 0;
        while (start < s.length() && contains(chars, s.charAt(start))) start++;
        return s.substring(start);
    }

    public static String trimEnd(String s, char... chars) {
        int end = s.length();
        while (end > 0 && contains(chars, s.charAt(end - 1))) end--;
        return s.substring(0, end);
    }

    private static boolean contains(char[] chars, char c) {
        for (char x : chars) {
            if (x == c) return true;
        }
        return false;
    }

    public static String removePrefix(String s, String prefix) {
        return s.startsWith(prefix) ? s.substring(prefix.length()) : s;
    }

    public static String removeSuffix(String s, String suffix) {
        return s.endsWith(suffix) ? s.substring(0, s.length() - suffix.length()) : s;
    }

    /** Texto antes da primeira ocorrência de {@code delimiter}; o texto inteiro se não houver. */
    public static String substringBefore(String s, String delimiter) {
        int i = s.indexOf(delimiter);
        return i < 0 ? s : s.substring(0, i);
    }

    public static String substringBefore(String s, char delimiter) {
        int i = s.indexOf(delimiter);
        return i < 0 ? s : s.substring(0, i);
    }

    /** Texto depois da primeira ocorrência de {@code delimiter}; {@code missing} se não houver. */
    public static String substringAfter(String s, char delimiter, String missing) {
        int i = s.indexOf(delimiter);
        return i < 0 ? missing : s.substring(i + 1);
    }

    /** Texto depois da última ocorrência de {@code delimiter}; o texto inteiro se não houver. */
    public static String substringAfterLast(String s, char delimiter) {
        int i = s.lastIndexOf(delimiter);
        return i < 0 ? s : s.substring(i + 1);
    }

    /** Texto antes da última ocorrência de {@code delimiter}; o texto inteiro se não houver. */
    public static String substringBeforeLast(String s, char delimiter) {
        int i = s.lastIndexOf(delimiter);
        return i < 0 ? s : s.substring(0, i);
    }

    // ---------------------------------------------------------------- divisão

    /** Divide o texto em qualquer um dos separadores, mantendo os pedaços vazios. */
    public static List<String> split(String s, char... delimiters) {
        List<String> out = new ArrayList<>();
        int start = 0;
        for (int i = 0; i < s.length(); i++) {
            if (contains(delimiters, s.charAt(i))) {
                out.add(s.substring(start, i));
                start = i + 1;
            }
        }
        out.add(s.substring(start));
        return out;
    }

    /** Como {@link #split}, mas sem os pedaços vazios. */
    public static List<String> splitNonEmpty(String s, char... delimiters) {
        List<String> out = new ArrayList<>();
        for (String part : split(s, delimiters)) {
            if (!part.isEmpty()) out.add(part);
        }
        return out;
    }

    public static int count(String s, char c) {
        int n = 0;
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) == c) n++;
        }
        return n;
    }

    public static boolean hasNonAscii(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) > 127) return true;
        }
        return false;
    }

    // ---------------------------------------------------------------- números

    /** Lê um inteiro; null se o texto não for um número. */
    public static Integer toIntOrNull(String s) {
        try {
            return Integer.parseInt(s);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    // ----------------------------------------------------------------- listas

    /** Lista que não pode ser alterada. */
    public static List<String> listOf(String... values) {
        return Collections.unmodifiableList(new ArrayList<>(Arrays.asList(values)));
    }

    /** Conjunto que não pode ser alterado; mantém a ordem e aceita itens repetidos na entrada. */
    public static Set<String> setOf(String... values) {
        return Collections.unmodifiableSet(new LinkedHashSet<>(Arrays.asList(values)));
    }
}
