package com.example.klin_kercher.data;

import android.content.Context;
import android.content.res.AssetManager;

import com.example.klin_kercher.core.Strings;
import com.example.klin_kercher.core.importer.ImportResult;
import com.example.klin_kercher.core.importer.ListImporter;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Properties;

/**
 * Listas que vêm dentro do APK, na pasta app/src/main/assets/base/.
 *
 * Convenção de nomes:
 *   hashes_*.txt   → listas de hashes (SHA-256, SHA-1 ou MD5)
 *   dominios_*.txt → listas de domínios (uma por linha, hosts, AdBlock)
 *   urls_*.txt     → listas de endereços completos (URLhaus, OpenPhish)
 *
 * O arquivo base.properties traz a versão e o nome de cada fonte. Quando a versão muda
 * (ao rodar tools/atualizar_base.py e gerar um novo APK), a parte embutida da base é recarregada.
 */
public final class BundledBase {

    public static final String DIR = "base";
    private static final String SOURCE_PREFIX = "fonte.";

    private final AssetManager assets;

    public BundledBase(Context context) {
        this.assets = context.getAssets();
    }

    /** O que o arquivo base.properties diz sobre as listas embutidas. */
    public static final class Info {
        private final String version;
        private final String date;
        private final Map<String, String> sources;

        Info(String version, String date, Map<String, String> sources) {
            this.version = version;
            this.date = date;
            this.sources = sources;
        }

        public String getVersion() {
            return version;
        }

        /** Texto livre com a data em que as listas foram geradas; pode ser null. */
        public String getDate() {
            return date;
        }

        /** Nome do arquivo → nome da fonte (ex.: "hashes_malwarebazaar.txt" → "MalwareBazaar"). */
        public Map<String, String> getSources() {
            return sources;
        }
    }

    public Info info() {
        Properties props = new Properties();
        try (Reader reader = new InputStreamReader(assets.open(DIR + "/base.properties"), StandardCharsets.UTF_8)) {
            props.load(reader);
        } catch (IOException e) {
            return new Info("0", null, new HashMap<String, String>());
        }
        Map<String, String> sources = new HashMap<>();
        for (String key : props.stringPropertyNames()) {
            if (key.startsWith(SOURCE_PREFIX)) sources.put(key.substring(SOURCE_PREFIX.length()), props.getProperty(key));
        }
        return new Info(props.getProperty("versao", "0"), props.getProperty("gerado_em"), sources);
    }

    /**
     * Recarrega a parte embutida da base se a versão do APK for diferente da que está no banco.
     *
     * @param force recarrega mesmo que a versão seja a mesma
     * @return true se a base foi recarregada
     */
    public boolean ensureLoaded(ThreatDatabase db, boolean force) throws IOException {
        Info info = info();
        if (!force && info.getVersion().equals(db.getMeta(ThreatDatabase.META_BUNDLED_VERSION))) return false;

        db.deleteByOrigin(ThreatDatabase.ORIGIN_BUNDLED);
        String[] files = assets.list(DIR);
        if (files != null) {
            Arrays.sort(files);
            for (String file : files) {
                ImportResult result = parse(file);
                if (result == null) continue;
                String source = info.getSources().get(file);
                if (source == null) source = Strings.substringBeforeLast(file, '.');
                db.insert(result, source, ThreatDatabase.ORIGIN_BUNDLED);
            }
        }
        db.setMeta(ThreatDatabase.META_BUNDLED_VERSION, info.getVersion());
        db.setMeta(ThreatDatabase.META_BUNDLED_DATE, info.getDate());
        return true;
    }

    /** Lê uma lista embutida conforme o prefixo do nome; null se o arquivo não for uma lista. */
    private ImportResult parse(String file) throws IOException {
        boolean isList = file.endsWith(".txt") || file.endsWith(".csv");
        boolean hashes = file.startsWith("hashes_");
        boolean addresses = file.startsWith("dominios_") || file.startsWith("urls_");
        if (!isList || !(hashes || addresses)) return null;
        try (InputStream in = assets.open(DIR + "/" + file);
             BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            return hashes ? ListImporter.parseHashes(reader) : ListImporter.parseDomainsAndUrls(reader);
        }
    }
}
