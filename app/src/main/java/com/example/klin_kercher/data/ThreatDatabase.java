package com.example.klin_kercher.data;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;
import android.database.sqlite.SQLiteStatement;

import com.example.klin_kercher.core.FileHashes;
import com.example.klin_kercher.core.ThreatLookup;
import com.example.klin_kercher.core.ThreatMatch;
import com.example.klin_kercher.core.importer.ImportResult;
import com.example.klin_kercher.core.importer.ThreatEntry;

import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Base local de ameaças (SQLite), guardada só no aparelho.
 *
 * Cada registro tem uma origem:
 *  - {@link #ORIGIN_BUNDLED}: veio embutido no APK (pasta assets/base, gerada por tools/atualizar_base.py);
 *  - {@link #ORIGIN_IMPORTED}: importado pelo usuário na tela "Base local".
 */
public final class ThreatDatabase extends SQLiteOpenHelper implements ThreatLookup {

    private static final String DB_NAME = "klin_kercher_ameacas.db";
    private static final int DB_VERSION = 1;

    private static final String TABLE_HASHES = "hashes";
    private static final String TABLE_DOMAINS = "domains";
    private static final String TABLE_URLS = "urls";

    public static final int ORIGIN_BUNDLED = 0;
    public static final int ORIGIN_IMPORTED = 1;

    public static final String META_BUNDLED_VERSION = "bundled_version";
    public static final String META_BUNDLED_DATE = "bundled_date";

    private static volatile ThreatDatabase instance;

    /** A base do app. É uma só para o processo inteiro. */
    public static ThreatDatabase get(Context context) {
        ThreatDatabase db = instance;
        if (db == null) {
            synchronized (ThreatDatabase.class) {
                db = instance;
                if (db == null) {
                    db = new ThreatDatabase(context.getApplicationContext(), DB_NAME);
                    instance = db;
                }
            }
        }
        return db;
    }

    /** Base temporária, só na memória: usada nos testes para não mexer na base do app. */
    public static ThreatDatabase inMemory(Context context) {
        return new ThreatDatabase(context.getApplicationContext(), null);
    }

    private ThreatDatabase(Context context, String name) {
        super(context, name, null, DB_VERSION);
        // permite consultar a base enquanto uma lista grande está sendo gravada
        // (não se aplica à base em memória, que não tem arquivo)
        if (name != null) setWriteAheadLoggingEnabled(true);
    }

    /** Quantos itens a base tem. */
    public static final class Stats {
        private final int hashes;
        private final int domains;
        private final int urls;
        private final int imported;
        private final String bundledVersion;
        private final String bundledDate;

        Stats(int hashes, int domains, int urls, int imported, String bundledVersion, String bundledDate) {
            this.hashes = hashes;
            this.domains = domains;
            this.urls = urls;
            this.imported = imported;
            this.bundledVersion = bundledVersion;
            this.bundledDate = bundledDate;
        }

        public int getHashes() {
            return hashes;
        }

        public int getDomains() {
            return domains;
        }

        public int getUrls() {
            return urls;
        }

        public int getTotal() {
            return hashes + domains + urls;
        }

        /** Itens importados pelo usuário (os demais vieram com o app). */
        public int getImported() {
            return imported;
        }

        /** Versão das listas embutidas; pode ser null. */
        public String getBundledVersion() {
            return bundledVersion;
        }

        /** Texto com a data das listas embutidas; pode ser null. */
        public String getBundledDate() {
            return bundledDate;
        }
    }

    @Override
    public void onCreate(SQLiteDatabase db) {
        for (String table : Arrays.asList(TABLE_HASHES, TABLE_DOMAINS, TABLE_URLS)) {
            db.execSQL("CREATE TABLE " + table
                    + " (value TEXT PRIMARY KEY NOT NULL, label TEXT, source TEXT, origin INTEGER NOT NULL) WITHOUT ROWID");
        }
        db.execSQL("CREATE TABLE meta (key TEXT PRIMARY KEY NOT NULL, value TEXT) WITHOUT ROWID");
    }

    @Override
    public void onUpgrade(SQLiteDatabase db, int oldVersion, int newVersion) {
        // Primeira versão do esquema: nada a migrar ainda.
    }

    // ------------------------------------------------------------- consultas

    @Override
    public ThreatMatch matchDomain(List<String> hosts) {
        return matchIn(TABLE_DOMAINS, hosts, ThreatMatch.Kind.DOMAIN);
    }

    @Override
    public ThreatMatch matchUrl(List<String> urlKeys) {
        return matchIn(TABLE_URLS, urlKeys, ThreatMatch.Kind.URL);
    }

    @Override
    public ThreatMatch matchHash(FileHashes hashes) {
        List<String> values = Arrays.asList(hashes.getSha256(), hashes.getSha1(), hashes.getMd5());
        return matchIn(TABLE_HASHES, values, ThreatMatch.Kind.HASH);
    }

    /** Procura qualquer um dos valores; se vários baterem, devolve o primeiro da lista (o mais específico). */
    private ThreatMatch matchIn(String table, List<String> values, ThreatMatch.Kind kind) {
        if (values.isEmpty()) return null;
        StringBuilder placeholders = new StringBuilder();
        for (int i = 0; i < values.size(); i++) placeholders.append(i == 0 ? "?" : ",?");

        Map<String, ThreatMatch> found = new HashMap<>();
        String sql = "SELECT value, label, source FROM " + table + " WHERE value IN (" + placeholders + ")";
        try (Cursor c = getReadableDatabase().rawQuery(sql, values.toArray(new String[0]))) {
            while (c.moveToNext()) {
                String value = c.getString(0);
                String label = c.isNull(1) ? null : c.getString(1);
                String source = c.isNull(2) ? null : c.getString(2);
                found.put(value, new ThreatMatch(kind, value, label, source));
            }
        }
        for (String value : values) {
            ThreatMatch match = found.get(value);
            if (match != null) return match;
        }
        return null;
    }

    public Stats stats() {
        SQLiteDatabase db = getReadableDatabase();
        String onlyImported = " WHERE origin = " + ORIGIN_IMPORTED;
        int imported = 0;
        for (String table : Arrays.asList(TABLE_HASHES, TABLE_DOMAINS, TABLE_URLS)) {
            imported += count(db, "SELECT COUNT(*) FROM " + table + onlyImported);
        }
        return new Stats(
                count(db, "SELECT COUNT(*) FROM " + TABLE_HASHES),
                count(db, "SELECT COUNT(*) FROM " + TABLE_DOMAINS),
                count(db, "SELECT COUNT(*) FROM " + TABLE_URLS),
                imported,
                getMeta(META_BUNDLED_VERSION),
                getMeta(META_BUNDLED_DATE));
    }

    private static int count(SQLiteDatabase db, String sql) {
        try (Cursor c = db.rawQuery(sql, null)) {
            return c.moveToFirst() ? c.getInt(0) : 0;
        }
    }

    // ------------------------------------------------------------- gravação

    /** Insere os itens de uma importação. Itens já existentes são mantidos. Retorna quantos eram novos. */
    public int insert(ImportResult result, String source, int origin) {
        SQLiteDatabase db = getWritableDatabase();
        int added = 0;
        db.beginTransaction();
        try {
            added += insertRows(db, TABLE_HASHES, result.getHashes(), source, origin);
            added += insertRows(db, TABLE_DOMAINS, result.getDomains(), source, origin);
            added += insertRows(db, TABLE_URLS, result.getUrls(), source, origin);
            db.setTransactionSuccessful();
        } finally {
            db.endTransaction();
        }
        return added;
    }

    private static int insertRows(SQLiteDatabase db, String table, List<ThreatEntry> rows, String source, int origin) {
        if (rows.isEmpty()) return 0;
        int added = 0;
        String sql = "INSERT OR IGNORE INTO " + table + " (value, label, source, origin) VALUES (?, ?, ?, ?)";
        try (SQLiteStatement statement = db.compileStatement(sql)) {
            for (ThreatEntry row : rows) {
                statement.clearBindings();
                statement.bindString(1, row.getValue());
                if (row.getLabel() == null) {
                    statement.bindNull(2);
                } else {
                    statement.bindString(2, row.getLabel());
                }
                statement.bindString(3, source);
                statement.bindLong(4, origin);
                // devolve o número de linhas gravadas: 0 quando o item já existia e foi ignorado
                if (statement.executeUpdateDelete() > 0) added++;
            }
        }
        return added;
    }

    public void deleteByOrigin(int origin) {
        SQLiteDatabase db = getWritableDatabase();
        db.beginTransaction();
        try {
            for (String table : Arrays.asList(TABLE_HASHES, TABLE_DOMAINS, TABLE_URLS)) {
                db.delete(table, "origin = ?", new String[]{String.valueOf(origin)});
            }
            db.setTransactionSuccessful();
        } finally {
            db.endTransaction();
        }
    }

    /** Valor guardado para a chave; null se não houver. */
    public String getMeta(String key) {
        try (Cursor c = getReadableDatabase().rawQuery("SELECT value FROM meta WHERE key = ?", new String[]{key})) {
            return c.moveToFirst() && !c.isNull(0) ? c.getString(0) : null;
        }
    }

    public void setMeta(String key, String value) {
        ContentValues values = new ContentValues();
        values.put("key", key);
        values.put("value", value);
        getWritableDatabase().insertWithOnConflict("meta", null, values, SQLiteDatabase.CONFLICT_REPLACE);
    }
}
