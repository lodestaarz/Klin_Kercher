package com.example.klin_kercher.ui.screens;

import android.os.Bundle;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.IdRes;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.annotation.StringRes;
import androidx.fragment.app.Fragment;
import androidx.lifecycle.ViewModelProvider;

import com.example.klin_kercher.R;
import com.example.klin_kercher.core.file.FileAnalysis;
import com.example.klin_kercher.data.ThreatDatabase;
import com.example.klin_kercher.ui.BaseState;
import com.example.klin_kercher.ui.FileState;
import com.example.klin_kercher.ui.MainViewModel;
import com.example.klin_kercher.ui.components.Ui;
import com.example.klin_kercher.ui.components.VerdictViews;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.progressindicator.LinearProgressIndicator;

/** Aba "Arquivos": o usuário escolhe um arquivo e vê o resultado da verificação. */
public class FilesFragment extends Fragment {

    /** Tipos mostrados no seletor de arquivos do sistema: todos. */
    private static final String[] ANY_FILE = {"*/*"};
    /** A barra de progresso vai de 0 a 1000 (décimos de porcento). */
    private static final int PROGRESS_MAX = 1000;

    private MainViewModel vm;

    /** Seletor de arquivos do sistema: não exige permissão de armazenamento. */
    private final ActivityResultLauncher<String[]> pickFile =
            registerForActivityResult(new ActivityResultContracts.OpenDocument(), uri -> {
                if (uri != null) vm.analyzeFile(uri);
            });

    private MaterialButton pickButton;
    private TextView knownHashes;
    private View progressCard;
    private TextView progressTitle;
    private LinearProgressIndicator progressDeterminate;
    private View progressIndeterminate;
    private TextView progressText;
    private View errorCard;
    private TextView errorText;
    private View resultCard;
    private View tipsCard;

    /** Resultado que está desenhado na tela, para não redesenhar a cada avanço da leitura. */
    private FileAnalysis shownResult;

    public FilesFragment() {
        super(R.layout.fragment_files);
    }

    @Override
    public void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        vm = new ViewModelProvider(requireActivity()).get(MainViewModel.class);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);
        pickButton = view.findViewById(R.id.pick_button);
        knownHashes = view.findViewById(R.id.known_hashes);
        progressCard = view.findViewById(R.id.progress_card);
        progressTitle = view.findViewById(R.id.progress_title);
        progressDeterminate = view.findViewById(R.id.progress_determinate);
        progressIndeterminate = view.findViewById(R.id.progress_indeterminate);
        progressText = view.findViewById(R.id.progress_text);
        errorCard = view.findViewById(R.id.error_card);
        errorText = view.findViewById(R.id.error_text);
        resultCard = view.findViewById(R.id.result_card);
        tipsCard = view.findViewById(R.id.tips_card);
        shownResult = null;

        pickButton.setOnClickListener(v -> pickFile.launch(ANY_FILE));
        view.findViewById(R.id.cancel_button).setOnClickListener(v -> vm.cancelFile());
        view.findViewById(R.id.clear_button).setOnClickListener(v -> vm.clearFile());

        vm.getFiles().observe(getViewLifecycleOwner(), this::render);
        vm.getBase().observe(getViewLifecycleOwner(), this::renderKnownHashes);
    }

    /** Redesenha a tela a partir do estado guardado no ViewModel. */
    private void render(FileState state) {
        FileAnalysis result = state.getResult();
        pickButton.setEnabled(!state.isRunning());
        pickButton.setText(result == null ? R.string.files_pick : R.string.files_pick_other);

        Ui.setVisible(progressCard, state.isRunning());
        if (state.isRunning()) renderProgress(state);

        Ui.setVisible(errorCard, state.getError() != null);
        errorText.setText(state.getError());

        Ui.setVisible(resultCard, result != null);
        if (result != null && result != shownResult) bindResult(result);
        shownResult = result;

        Ui.setVisible(tipsCard, result == null && !state.isRunning() && state.getError() == null);
    }

    private void renderProgress(FileState state) {
        String name = state.getFileName();
        progressTitle.setText(name != null ? getString(R.string.files_reading, name) : getString(R.string.files_opening));

        Long total = state.getTotalBytes();
        boolean knownSize = total != null && total > 0;
        Ui.setVisible(progressDeterminate, knownSize);
        Ui.setVisible(progressIndeterminate, !knownSize);
        Ui.setVisible(progressText, knownSize);
        if (knownSize) {
            double fraction = Math.min(1.0, (double) state.getBytesRead() / total);
            progressDeterminate.setProgressCompat((int) Math.round(fraction * PROGRESS_MAX), true);
            progressText.setText(getString(R.string.files_progress,
                    Ui.formatBytes(state.getBytesRead()), Ui.formatBytes(total)));
        }
    }

    /** "Base local: 1.234 hashes conhecidos." */
    private void renderKnownHashes(BaseState state) {
        ThreatDatabase.Stats stats = state.getStats();
        Ui.setVisible(knownHashes, stats != null);
        if (stats != null) {
            int n = stats.getHashes();
            knownHashes.setText(getString(n == 1 ? R.string.files_known_one : R.string.files_known_many,
                    Ui.formatCount(n)));
        }
    }

    private void bindResult(FileAnalysis a) {
        View card = resultCard;
        VerdictViews.bindBanner(card.findViewById(R.id.verdict_banner), a.getVerdict(), false);

        bindInfo(R.id.info_name, R.string.file_label_name, a.getFileName());
        bindInfo(R.id.info_size, R.string.file_label_size, Ui.formatBytes(a.getSize()));
        bindInfo(R.id.info_type, R.string.file_label_type, a.getRealType().getLabel());
        bindInfo(R.id.info_inner, R.string.file_label_inner, Ui.formatCount(a.getInnerEntries()));
        Ui.setVisible(card.findViewById(R.id.info_inner), a.getInnerEntries() > 0);

        boolean hasFindings = !a.getFindings().isEmpty();
        LinearLayout findings = card.findViewById(R.id.findings);
        Ui.setVisible(findings, hasFindings);
        Ui.setVisible(card.findViewById(R.id.no_signals), !hasFindings);
        VerdictViews.showFindings(findings, a.getFindings());

        bindHash(R.id.hash_sha256, R.string.hash_sha256, a.getHashes().getSha256());
        bindHash(R.id.hash_sha1, R.string.hash_sha1, a.getHashes().getSha1());
        bindHash(R.id.hash_md5, R.string.hash_md5, a.getHashes().getMd5());
    }

    /** Preenche um par rótulo/valor (layout view_info_row). */
    private void bindInfo(@IdRes int rowId, @StringRes int label, String value) {
        View row = resultCard.findViewById(rowId);
        ((TextView) row.findViewById(R.id.info_label)).setText(label);
        ((TextView) row.findViewById(R.id.info_value)).setText(value);
    }

    /** Preenche uma linha de hash com seu botão de copiar (layout view_hash_row). */
    private void bindHash(@IdRes int rowId, @StringRes int labelRes, String hash) {
        View row = resultCard.findViewById(rowId);
        String label = getString(labelRes);
        ((TextView) row.findViewById(R.id.hash_label)).setText(label);
        ((TextView) row.findViewById(R.id.hash_value)).setText(hash);
        View copy = row.findViewById(R.id.hash_copy);
        copy.setContentDescription(getString(R.string.action_copy, label));
        copy.setOnClickListener(v -> Ui.copyToClipboard(requireContext(), label, hash));
    }

    @Override
    public void onDestroyView() {
        super.onDestroyView();
        // as views deixam de existir; solta as referências para a memória ser liberada
        pickButton = null;
        knownHashes = null;
        progressCard = null;
        progressTitle = null;
        progressDeterminate = null;
        progressIndeterminate = null;
        progressText = null;
        errorCard = null;
        errorText = null;
        resultCard = null;
        tipsCard = null;
        shownResult = null;
    }
}
