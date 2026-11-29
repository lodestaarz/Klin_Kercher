package com.example.klin_kercher.ui;

import android.app.Application;
import android.content.ContentResolver;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;

import androidx.annotation.NonNull;
import androidx.annotation.StringRes;
import androidx.lifecycle.AndroidViewModel;
import androidx.lifecycle.LiveData;
import androidx.lifecycle.MutableLiveData;

import com.example.klin_kercher.R;
import com.example.klin_kercher.core.Strings;
import com.example.klin_kercher.core.file.FileAnalysis;
import com.example.klin_kercher.core.file.FileAnalyzer;
import com.example.klin_kercher.core.importer.ImportResult;
import com.example.klin_kercher.core.importer.ListImporter;
import com.example.klin_kercher.core.url.UrlAnalysis;
import com.example.klin_kercher.core.url.UrlAnalyzer;
import com.example.klin_kercher.core.url.UrlExtractor;
import com.example.klin_kercher.data.BundledBase;
import com.example.klin_kercher.data.ThreatDatabase;
import com.example.klin_kercher.data.UriFiles;

import java.io.BufferedReader;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.UnaryOperator;

/**
 * Estado das três telas. Sobrevive à rotação do aparelho, então uma análise em andamento não se perde.
 *
 * Toda análise roda fora da thread principal (para a tela não travar) e sem internet. As telas
 * observam os {@link LiveData} abaixo, que só são alterados na thread principal.
 */
public class MainViewModel extends AndroidViewModel {

    private final ThreatDatabase db;
    private final BundledBase bundled;
    private final UrlAnalyzer urlAnalyzer;
    private final FileAnalyzer fileAnalyzer;

    private final MutableLiveData<Tab> tab = new MutableLiveData<>(Tab.LINKS);
    private final MutableLiveData<LinkState> links = new MutableLiveData<>(new LinkState());
    private final MutableLiveData<FileState> files = new MutableLiveData<>(new FileState());
    private final MutableLiveData<BaseState> base = new MutableLiveData<>(new BaseState());

    /** Análises de links e de arquivos. */
    private final ExecutorService analysisExecutor = Executors.newFixedThreadPool(2);
    /** Carga e manutenção da base: uma operação por vez, na ordem em que foram pedidas. */
    private final ExecutorService databaseExecutor = Executors.newSingleThreadExecutor();
    private final Handler mainThread = new Handler(Looper.getMainLooper());

    /** Liberado quando a base embutida terminou de carregar (só demora na primeira abertura). */
    private final CountDownLatch baseReady = new CountDownLatch(1);

    /** Número do último pedido de análise de links; o resultado de um pedido antigo é descartado. */
    private int linkRequest = 0;
    /** Sinal de cancelamento da leitura de arquivo em andamento; null se não houver. */
    private AtomicBoolean fileCancelled = null;

    public MainViewModel(@NonNull Application app) {
        super(app);
        db = ThreatDatabase.get(app);
        bundled = new BundledBase(app);
        urlAnalyzer = new UrlAnalyzer(db);
        fileAnalyzer = new FileAnalyzer(db);

        databaseExecutor.execute(() -> {
            String error = null;
            try {
                bundled.ensureLoaded(db, false);
            } catch (Exception e) {
                error = text(R.string.base_load_failed, describe(e));
            }
            baseReady.countDown();
            refreshStats(error);
        });
    }

    public LiveData<Tab> getTab() {
        return tab;
    }

    public LiveData<LinkState> getLinks() {
        return links;
    }

    public LiveData<FileState> getFiles() {
        return files;
    }

    public LiveData<BaseState> getBase() {
        return base;
    }

    public void selectTab(Tab selected) {
        if (tab.getValue() != selected) tab.setValue(selected);
    }

    // ------------------------------------------------------------------ links

    public void onLinkInputChange(String text) {
        LinkState current = current(links);
        if (!current.getInput().equals(text)) links.setValue(current.withInput(text));
    }

    public void analyzeLinks() {
        LinkState current = current(links);
        String text = Strings.trim(current.getInput());
        if (text.isEmpty()) return;
        links.setValue(current.analyzing());
        int request = ++linkRequest;

        analysisExecutor.execute(() -> {
            if (!awaitBaseReady()) return;
            List<UrlAnalysis> results = new ArrayList<>();
            try {
                List<String> candidates = UrlExtractor.extract(text);
                if (candidates.isEmpty()) candidates = Collections.singletonList(text);
                for (String candidate : candidates) {
                    UrlAnalysis analysis = urlAnalyzer.analyze(candidate);
                    if (analysis.isRecognized()) results.add(analysis);
                }
            } catch (RuntimeException e) {
                // um texto que o analisador não consegue ler é tratado como "nenhum link encontrado"
                results.clear();
            }
            List<UrlAnalysis> finished = Collections.unmodifiableList(results);
            mainThread.post(() -> {
                if (request == linkRequest) links.setValue(current(links).finished(finished));
            });
        });
    }

    public void clearLinks() {
        linkRequest++; // descarta o resultado de uma análise ainda em andamento
        links.setValue(new LinkState());
    }

    /** Texto recebido por "Compartilhar" ou pelo menu de seleção de texto. */
    public void analyzeSharedText(String text) {
        selectTab(Tab.LINKS);
        links.setValue(current(links).withInput(Strings.trim(text)));
        analyzeLinks();
    }

    // ---------------------------------------------------------------- arquivos

    public void analyzeFile(Uri uri) {
        selectTab(Tab.FILES);
        cancelFileJob();
        AtomicBoolean cancelled = new AtomicBoolean(false);
        fileCancelled = cancelled;
        files.setValue(FileState.starting());
        ContentResolver resolver = getApplication().getContentResolver();

        analysisExecutor.execute(() -> {
            try {
                UriFiles.Info info = UriFiles.info(resolver, uri);
                updateFile(cancelled, state -> state.withFile(info.getName(), info.getSize()));
                if (!awaitBaseReady()) return;
                FileAnalysis result;
                try (InputStream input = resolver.openInputStream(uri)) {
                    if (input == null) throw new FileNotFoundException(text(R.string.files_error_no_access));
                    result = fileAnalyzer.analyze(
                            info.getName(),
                            input,
                            read -> updateFile(cancelled, state -> state.withBytesRead(read)),
                            cancelled::get);
                }
                updateFile(cancelled, state -> state.finished(result));
            } catch (CancellationException e) {
                // cancelFile() ou clearFile() já atualizaram a tela
            } catch (SecurityException e) {
                failFile(cancelled, text(R.string.files_error_permission));
            } catch (IOException e) {
                String reason = e.getMessage() != null ? e.getMessage() : text(R.string.files_error_read_generic);
                failFile(cancelled, text(R.string.files_error_read, reason));
            } catch (RuntimeException e) {
                failFile(cancelled, text(R.string.error_unexpected, describe(e)));
            }
        });
    }

    public void cancelFile() {
        cancelFileJob();
        files.setValue(current(files).failed(text(R.string.files_cancelled)));
    }

    public void clearFile() {
        cancelFileJob();
        files.setValue(new FileState());
    }

    private void cancelFileJob() {
        if (fileCancelled != null) fileCancelled.set(true);
        fileCancelled = null;
    }

    private void failFile(AtomicBoolean job, String message) {
        updateFile(job, state -> state.failed(message));
    }

    /** Aplica a alteração na thread principal, desde que a leitura {@code job} ainda seja a atual. */
    private void updateFile(AtomicBoolean job, UnaryOperator<FileState> change) {
        mainThread.post(() -> {
            if (fileCancelled == job && !job.get()) files.setValue(change.apply(current(files)));
        });
    }

    // -------------------------------------------------------------- base local

    public void importList(Uri uri, ListKind kind) {
        base.setValue(current(base).working());
        ContentResolver resolver = getApplication().getContentResolver();
        databaseExecutor.execute(() -> refreshStats(importInBackground(resolver, uri, kind)));
    }

    /** Lê a lista, grava na base e devolve o aviso a mostrar. */
    private String importInBackground(ContentResolver resolver, Uri uri, ListKind kind) {
        try {
            UriFiles.Info info = UriFiles.info(resolver, uri);
            String name = info.getName();
            ImportResult parsed;
            try (InputStream input = resolver.openInputStream(uri)) {
                if (input == null) return text(R.string.import_cannot_open, name);
                BufferedReader reader = new BufferedReader(new InputStreamReader(input, StandardCharsets.UTF_8));
                parsed = kind == ListKind.HASHES
                        ? ListImporter.parseHashes(reader)
                        : ListImporter.parseDomainsAndUrls(reader);
            }
            if (parsed.getTotal() == 0) {
                return text(kind == ListKind.HASHES ? R.string.import_empty_hashes : R.string.import_empty_domains, name);
            }
            int added = db.insert(parsed, text(R.string.import_source, name), ThreatDatabase.ORIGIN_IMPORTED);
            int repeated = parsed.getTotal() - added;
            StringBuilder message = new StringBuilder();
            message.append(text(added == 1 ? R.string.import_added_one : R.string.import_added_many, name, added));
            if (repeated > 0) message.append(text(R.string.import_repeated, repeated));
            if (parsed.getSkippedLines() > 0) message.append(text(R.string.import_skipped, parsed.getSkippedLines()));
            return message.append('.').toString();
        } catch (Exception e) {
            return text(R.string.import_failed, describe(e));
        }
    }

    public void clearImported() {
        base.setValue(current(base).working());
        databaseExecutor.execute(() -> {
            String message;
            try {
                db.deleteByOrigin(ThreatDatabase.ORIGIN_IMPORTED);
                message = text(R.string.base_imported_removed);
            } catch (RuntimeException e) {
                message = text(R.string.error_unexpected, describe(e));
            }
            refreshStats(message);
        });
    }

    public void reloadBundled() {
        base.setValue(current(base).working());
        databaseExecutor.execute(() -> {
            String message;
            try {
                bundled.ensureLoaded(db, true);
                message = text(R.string.base_reloaded);
            } catch (Exception e) {
                message = text(R.string.base_reload_failed, describe(e));
            }
            refreshStats(message);
        });
    }

    public void dismissBaseMessage() {
        base.setValue(current(base).withoutMessage());
    }

    /** Reconta os itens da base (fora da thread principal) e atualiza a tela. */
    private void refreshStats(String message) {
        ThreatDatabase.Stats stats;
        try {
            stats = db.stats();
        } catch (RuntimeException e) {
            stats = null;
        }
        ThreatDatabase.Stats counted = stats;
        mainThread.post(() -> base.setValue(current(base).ready(counted, message)));
    }

    // ------------------------------------------------------------------ apoio

    /** Espera a base embutida carregar. Devolve false se a espera for interrompida (app fechando). */
    private boolean awaitBaseReady() {
        try {
            baseReady.await();
            return true;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    /** Valor atual de um estado; os estados deste ViewModel sempre têm valor. */
    private static <T> T current(LiveData<T> data) {
        return Objects.requireNonNull(data.getValue());
    }

    private String text(@StringRes int id, Object... args) {
        return getApplication().getString(id, args);
    }

    private static String describe(Exception e) {
        return e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
    }

    @Override
    protected void onCleared() {
        cancelFileJob();
        mainThread.removeCallbacksAndMessages(null);
        analysisExecutor.shutdownNow();
        databaseExecutor.shutdown();
    }
}
