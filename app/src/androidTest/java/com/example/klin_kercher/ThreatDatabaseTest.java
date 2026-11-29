package com.example.klin_kercher;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.example.klin_kercher.core.FileHashes;
import com.example.klin_kercher.core.Finding;
import com.example.klin_kercher.core.ThreatMatch;
import com.example.klin_kercher.core.Verdict;
import com.example.klin_kercher.core.importer.ImportResult;
import com.example.klin_kercher.core.importer.ThreatEntry;
import com.example.klin_kercher.core.url.UrlAnalysis;
import com.example.klin_kercher.core.url.UrlAnalyzer;
import com.example.klin_kercher.data.BundledBase;
import com.example.klin_kercher.data.ThreatDatabase;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.IOException;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Testes da base SQLite. Rodam num celular ou emulador:
 * botão direito em app/src/androidTest → Run, ou {@code ./gradlew connectedAndroidTest}.
 *
 * Usam uma base temporária em memória; a base de verdade do app não é alterada.
 */
@RunWith(AndroidJUnit4.class)
public class ThreatDatabaseTest {

    private static final String SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
    private static final String SHA1 = "3395856ce81f2b7382dee72602f798b642f14140";
    private static final String MD5 = "44d88612fea8a8f36de82e1278abb02f";

    private Context context;
    private ThreatDatabase db;

    @Before
    public void openDatabase() {
        context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        db = ThreatDatabase.inMemory(context);
    }

    @After
    public void closeDatabase() {
        db.close();
    }

    private static List<ThreatEntry> entries(String... valuesAndLabels) {
        ThreatEntry[] out = new ThreatEntry[valuesAndLabels.length / 2];
        for (int i = 0; i < out.length; i++) out[i] = new ThreatEntry(valuesAndLabels[i * 2], valuesAndLabels[i * 2 + 1]);
        return Arrays.asList(out);
    }

    private static ImportResult sampleList() {
        return new ImportResult(
                entries(SHA1, "Teste"),
                entries("golpe.example.com", "phishing", "outro.example.org", null),
                entries("site.example.net/boleto.php", "malware_download"),
                0);
    }

    @Test
    public void appPackageIsCorrect() {
        assertEquals("com.example.klin_kercher", context.getPackageName());
    }

    @Test
    public void emptyDatabaseMatchesNothing() {
        assertNull(db.matchDomain(Arrays.asList("a.example.com", "example.com")));
        assertNull(db.matchUrl(Collections.singletonList("example.com/x")));
        assertNull(db.matchHash(new FileHashes(SHA256, SHA1, MD5)));
        assertNull(db.matchDomain(Collections.<String>emptyList()));
        assertEquals(0, db.stats().getTotal());
    }

    @Test
    public void insertedItemsAreFound() {
        assertEquals(4, db.insert(sampleList(), "lista de teste", ThreatDatabase.ORIGIN_IMPORTED));

        // o arquivo é reconhecido por qualquer um dos três hashes
        ThreatMatch hash = db.matchHash(new FileHashes(SHA256, SHA1, MD5));
        assertNotNull(hash);
        assertEquals(ThreatMatch.Kind.HASH, hash.getKind());
        assertEquals(SHA1, hash.getValue());
        assertEquals("Teste", hash.getLabel());
        assertEquals("lista de teste", hash.getSource());

        // subdomínio de um domínio bloqueado
        ThreatMatch domain = db.matchDomain(Arrays.asList("login.golpe.example.com", "golpe.example.com"));
        assertNotNull(domain);
        assertEquals("golpe.example.com", domain.getValue());
        assertEquals("phishing", domain.getLabel());

        // item gravado sem nome de ameaça
        ThreatMatch unlabeled = db.matchDomain(Collections.singletonList("outro.example.org"));
        assertNotNull(unlabeled);
        assertNull(unlabeled.getLabel());

        ThreatMatch url = db.matchUrl(Arrays.asList("site.example.net/boleto.php", "site.example.net/boleto.php/"));
        assertNotNull(url);
        assertEquals(ThreatMatch.Kind.URL, url.getKind());
        assertNull(db.matchUrl(Collections.singletonList("site.example.net/outra.php")));
    }

    @Test
    public void repeatedItemsAreNotCountedTwice() {
        assertEquals(4, db.insert(sampleList(), "primeira", ThreatDatabase.ORIGIN_IMPORTED));
        assertEquals(0, db.insert(sampleList(), "segunda", ThreatDatabase.ORIGIN_IMPORTED));
        assertEquals(4, db.stats().getTotal());
        // vale a origem de quem gravou primeiro
        assertEquals("primeira", db.matchDomain(Collections.singletonList("golpe.example.com")).getSource());
    }

    @Test
    public void statsSeparateImportedFromBundled() {
        db.insert(sampleList(), "embutida", ThreatDatabase.ORIGIN_BUNDLED);
        db.insert(new ImportResult(entries(MD5, null), Collections.<ThreatEntry>emptyList(),
                Collections.<ThreatEntry>emptyList(), 0), "importada", ThreatDatabase.ORIGIN_IMPORTED);

        ThreatDatabase.Stats stats = db.stats();
        assertEquals(2, stats.getHashes());
        assertEquals(2, stats.getDomains());
        assertEquals(1, stats.getUrls());
        assertEquals(5, stats.getTotal());
        assertEquals(1, stats.getImported());

        db.deleteByOrigin(ThreatDatabase.ORIGIN_IMPORTED);
        assertEquals(4, db.stats().getTotal());
        assertEquals(0, db.stats().getImported());
        assertNotNull(db.matchDomain(Collections.singletonList("golpe.example.com")));
    }

    @Test
    public void metaValuesAreStoredAndReplaced() {
        assertNull(db.getMeta("chave"));
        db.setMeta("chave", "um");
        db.setMeta("chave", "dois");
        assertEquals("dois", db.getMeta("chave"));
        db.setMeta("chave", null);
        assertNull(db.getMeta("chave"));
    }

    /** As listas que vêm no APK (assets/base) carregam e passam a valer nas análises. */
    @Test
    public void bundledListsAreLoaded() throws IOException {
        BundledBase bundled = new BundledBase(context);
        assertTrue(bundled.ensureLoaded(db, false));
        assertFalse("a mesma versão não deve ser carregada de novo", bundled.ensureLoaded(db, false));
        assertEquals(bundled.info().getVersion(), db.stats().getBundledVersion());
        assertEquals(0, db.stats().getImported());

        // o arquivo de teste EICAR está na lista de exemplo
        assertNotNull(db.matchHash(new FileHashes(SHA256, SHA1, MD5)));

        // e o domínio fictício de exemplo é bloqueado pelo analisador de links
        UrlAnalysis analysis = new UrlAnalyzer(db).analyze("https://login.golpe-exemplo.test/entrar");
        assertEquals(Verdict.PERIGOSO, analysis.getVerdict());
        boolean blocked = false;
        for (Finding f : analysis.getFindings()) {
            if (f.getCode().equals("BLOCKLIST")) blocked = true;
        }
        assertTrue(blocked);

        assertTrue(bundled.ensureLoaded(db, true));
    }
}
