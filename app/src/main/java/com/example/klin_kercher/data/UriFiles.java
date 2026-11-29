package com.example.klin_kercher.data;

import android.content.ContentResolver;
import android.database.Cursor;
import android.net.Uri;
import android.provider.OpenableColumns;

import com.example.klin_kercher.core.Strings;

/** Descobre nome e tamanho de um arquivo recebido pelo seletor de arquivos ou por compartilhamento. */
public final class UriFiles {

    private UriFiles() {
    }

    /** Nome e tamanho de um arquivo. */
    public static final class Info {
        private final String name;
        private final Long size;

        Info(String name, Long size) {
            this.name = name;
            this.size = size;
        }

        public String getName() {
            return name;
        }

        /** Tamanho em bytes; null quando o aplicativo de origem não informa. */
        public Long getSize() {
            return size;
        }
    }

    public static Info info(ContentResolver resolver, Uri uri) {
        String name = null;
        Long size = null;
        String[] columns = {OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE};
        try (Cursor c = resolver.query(uri, columns, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                int nameIndex = c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                int sizeIndex = c.getColumnIndex(OpenableColumns.SIZE);
                if (nameIndex >= 0 && !c.isNull(nameIndex)) name = c.getString(nameIndex);
                if (sizeIndex >= 0 && !c.isNull(sizeIndex)) size = c.getLong(sizeIndex);
            }
        } catch (Exception e) {
            // alguns aplicativos não respondem a consultas; usamos o fim do endereço como nome
        }
        if (name == null) {
            String last = uri.getLastPathSegment();
            String fallback = last == null ? "" : Strings.substringAfterLast(last, '/');
            name = Strings.isBlank(fallback) ? "arquivo" : fallback;
        }
        if (size != null && size < 0) size = null;
        return new Info(name, size);
    }
}
