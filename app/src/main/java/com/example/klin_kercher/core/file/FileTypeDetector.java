package com.example.klin_kercher.core.file;

import com.example.klin_kercher.core.Strings;

import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Descobre o tipo real de um arquivo pelo conteúdo e o tipo "prometido" pelo nome. */
public final class FileTypeDetector {

    private FileTypeDetector() {
    }

    /** Extensão → categoria que o nome do arquivo promete. */
    public static final Map<String, FileCategory> EXTENSION_CATEGORY = extensionCategories();

    private static Map<String, FileCategory> extensionCategories() {
        Map<String, FileCategory> map = new HashMap<>();
        put(map, FileCategory.DOCUMENT,
                "pdf", "doc", "docx", "docm", "dot", "dotx", "xls", "xlsx", "xlsm", "xlsb", "ppt", "pptx", "pptm",
                "pps", "ppsx", "odt", "ods", "odp", "rtf", "txt", "csv", "xml", "json", "md", "epub");
        put(map, FileCategory.IMAGE,
                "jpg", "jpeg", "png", "gif", "webp", "bmp", "heic", "heif", "tif", "tiff", "ico");
        put(map, FileCategory.MEDIA,
                "mp3", "mp4", "m4a", "m4v", "wav", "ogg", "opus", "oga", "mov", "avi", "mkv", "webm", "3gp", "aac",
                "flac", "wmv");
        put(map, FileCategory.ARCHIVE,
                "zip", "rar", "7z", "gz", "tgz", "tar", "bz2", "xz", "cab", "iso", "img");
        put(map, FileCategory.EXECUTABLE,
                "apk", "xapk", "apks", "aab", "dex", "exe", "scr", "msi", "bat", "cmd", "com", "pif", "vbs", "vbe",
                "js", "jse", "wsf", "wsh", "hta", "jar", "ps1", "lnk", "dll", "cpl", "sh", "bin", "elf", "so", "msix",
                "appx", "app", "dmg", "pkg", "reg");
        put(map, FileCategory.WEB,
                "html", "htm", "shtml", "xhtml", "svg", "mht", "mhtml");
        return Collections.unmodifiableMap(map);
    }

    private static void put(Map<String, FileCategory> map, FileCategory category, String... extensions) {
        for (String ext : extensions) map.put(ext, category);
    }

    /** Extensão do nome, em minúsculas e sem o ponto; "" se não houver. */
    public static String extensionOf(String fileName) {
        String clean = Strings.trimEnd(Strings.trim(fileName), '.', ' ');
        int dot = clean.lastIndexOf('.');
        if (dot <= 0 || dot == clean.length() - 1) return "";
        return Strings.lower(clean.substring(dot + 1));
    }

    /**
     * @param header primeiros bytes do arquivo
     * @param zipEntries nomes dos itens internos, quando o arquivo é um ZIP
     */
    public static RealType detect(byte[] header, List<String> zipEntries) {
        byte[] h = header;
        if (h.length == 0) return RealType.EMPTY;

        // ZIP e derivados (APK, JAR, Office, OpenDocument)
        if (startsWith(h, 0x50, 0x4B, 0x03, 0x04) || startsWith(h, 0x50, 0x4B, 0x05, 0x06)) {
            Set<String> names = new HashSet<>(zipEntries);
            if (names.contains("AndroidManifest.xml")) return RealType.APK;
            if (names.contains("[Content_Types].xml") || anyStartsWith(names, "word/", "xl/", "ppt/")) {
                return RealType.OOXML;
            }
            if (names.contains("mimetype") && ascii(h, 30, 8).equals("mimetype")) return RealType.ODF;
            if (names.contains("META-INF/MANIFEST.MF") && anyEndsWith(names, ".class")) return RealType.JAR;
            return RealType.ZIP;
        }
        if (startsWith(h, 0x25, 0x50, 0x44, 0x46)) return RealType.PDF; // %PDF
        // alguns PDFs têm lixo antes do cabeçalho; leitores aceitam até 1024 bytes
        if (indexOf(h, "%PDF-".getBytes(StandardCharsets.ISO_8859_1), 1024) >= 0) return RealType.PDF;
        if (startsWith(h, 0x4D, 0x5A)) return RealType.PE_EXE; // MZ
        if (startsWith(h, 0x7F, 0x45, 0x4C, 0x46)) return RealType.ELF;
        if (startsWith(h, 0x64, 0x65, 0x78, 0x0A)) return RealType.DEX; // dex\n
        if (startsWith(h, 0xFE, 0xED, 0xFA, 0xCE) || startsWith(h, 0xFE, 0xED, 0xFA, 0xCF)
                || startsWith(h, 0xCE, 0xFA, 0xED, 0xFE) || startsWith(h, 0xCF, 0xFA, 0xED, 0xFE)) {
            return RealType.MACHO;
        }
        if (startsWith(h, 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1)) return RealType.OLE;
        if (startsWith(h, 0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00)) return RealType.LNK;
        if (startsWith(h, 0x89, 0x50, 0x4E, 0x47)) return RealType.PNG;
        if (startsWith(h, 0xFF, 0xD8, 0xFF)) return RealType.JPEG;
        if (ascii(h, 0, 4).equals("GIF8")) return RealType.GIF;
        if (ascii(h, 0, 4).equals("RIFF") && ascii(h, 8, 4).equals("WEBP")) return RealType.WEBP;
        if (ascii(h, 0, 4).equals("RIFF") && ascii(h, 8, 4).equals("WAVE")) return RealType.WAV;
        if (ascii(h, 0, 2).equals("BM") && h.length > 14 && h[6] == 0 && h[7] == 0) return RealType.BMP;
        if (ascii(h, 4, 4).equals("ftyp")) {
            String brand = ascii(h, 8, 4);
            boolean image = brand.startsWith("hei") || brand.startsWith("mif1") || brand.equals("avif");
            return image ? RealType.HEIF : RealType.MP4;
        }
        if (ascii(h, 0, 3).equals("ID3") || startsWith(h, 0xFF, 0xFB) || startsWith(h, 0xFF, 0xF3)
                || startsWith(h, 0xFF, 0xF2)) {
            return RealType.MP3;
        }
        if (ascii(h, 0, 4).equals("OggS")) return RealType.OGG;
        if (startsWith(h, 0x1A, 0x45, 0xDF, 0xA3)) return RealType.MKV;
        if (startsWith(h, 0x52, 0x61, 0x72, 0x21, 0x1A, 0x07)) return RealType.RAR; // Rar!
        if (startsWith(h, 0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C)) return RealType.SEVEN_ZIP;
        if (startsWith(h, 0x1F, 0x8B)) return RealType.GZIP;
        if (ascii(h, 0, 5).equals("{\\rtf")) return RealType.RTF;
        if (ascii(h, 0, 2).equals("#!")) return RealType.SCRIPT;

        // Texto: decide entre HTML, SVG e texto comum
        if (looksLikeText(h)) {
            String start = new String(h, 0, Math.min(h.length, 1024), StandardCharsets.ISO_8859_1);
            // pula espaços e a marca de início de arquivo (BOM), que em Latin-1 aparece como "ï»¿"
            start = Strings.lower(Strings.trimStart(start, '﻿', 'ï', '»', '¿', ' ', '\n', '\r', '\t'));
            if (start.startsWith("<!doctype html") || start.contains("<html") || start.startsWith("<head")
                    || start.startsWith("<script")) {
                return RealType.HTML;
            }
            if (start.contains("<svg")) return RealType.SVG;
            return RealType.TEXT;
        }
        return RealType.UNKNOWN;
    }

    /** true se o arquivo começa com os bytes informados (valores de 0 a 255). */
    private static boolean startsWith(byte[] h, int... bytes) {
        if (h.length < bytes.length) return false;
        for (int i = 0; i < bytes.length; i++) {
            if ((h[i] & 0xFF) != bytes[i]) return false;
        }
        return true;
    }

    /** Trecho do cabeçalho lido como texto; "" se o arquivo for menor que isso. */
    private static String ascii(byte[] h, int from, int len) {
        if (h.length < from + len) return "";
        return new String(h, from, len, StandardCharsets.ISO_8859_1);
    }

    private static boolean anyStartsWith(Set<String> names, String... prefixes) {
        for (String name : names) {
            for (String prefix : prefixes) {
                if (name.startsWith(prefix)) return true;
            }
        }
        return false;
    }

    private static boolean anyEndsWith(Set<String> names, String suffix) {
        for (String name : names) {
            if (name.endsWith(suffix)) return true;
        }
        return false;
    }

    /** Texto não tem byte zero e quase não tem caracteres de controle. */
    private static boolean looksLikeText(byte[] h) {
        int n = Math.min(h.length, 4096);
        if (n == 0) return false;
        int bad = 0;
        for (int i = 0; i < n; i++) {
            int b = h[i] & 0xFF;
            if (b == 0) return false;
            if (b < 9 || (b >= 14 && b <= 31)) bad++;
        }
        return bad * 100 / n < 2;
    }

    /** Posição de {@code needle} no cabeçalho, procurando só até {@code limit}; -1 se não achar. */
    private static int indexOf(byte[] h, byte[] needle, int limit) {
        int max = Math.min(h.length - needle.length, limit);
        for (int i = 0; i <= max; i++) {
            boolean match = true;
            for (int j = 0; j < needle.length; j++) {
                if (h[i + j] != needle[j]) {
                    match = false;
                    break;
                }
            }
            if (match) return i;
        }
        return -1;
    }
}
