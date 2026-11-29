package com.example.klin_kercher.ui.screens;

import android.os.Bundle;
import android.view.View;
import android.widget.TextView;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.IdRes;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.annotation.StringRes;
import androidx.appcompat.app.AlertDialog;
import androidx.fragment.app.Fragment;
import androidx.lifecycle.ViewModelProvider;

import com.example.klin_kercher.R;
import com.example.klin_kercher.data.ThreatDatabase;
import com.example.klin_kercher.ui.BaseState;
import com.example.klin_kercher.ui.ListKind;
import com.example.klin_kercher.ui.MainViewModel;
import com.example.klin_kercher.ui.components.Ui;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;

/** Aba "Base local": mostra quantos itens a base tem e permite importar listas. */
public class BaseFragment extends Fragment {

    /** Tipos mostrados no seletor de arquivos: listas costumam ser texto, mas nem todo app as marca assim. */
    private static final String[] TEXT_FILES = {"text/*", "application/csv", "application/octet-stream", "*/*"};

    private MainViewModel vm;

    // Seletores de arquivo do sistema (não exigem permissão de armazenamento)
    private final ActivityResultLauncher<String[]> pickHashList =
            registerForActivityResult(new ActivityResultContracts.OpenDocument(), uri -> {
                if (uri != null) vm.importList(uri, ListKind.HASHES);
            });
    private final ActivityResultLauncher<String[]> pickDomainList =
            registerForActivityResult(new ActivityResultContracts.OpenDocument(), uri -> {
                if (uri != null) vm.importList(uri, ListKind.DOMAINS);
            });

    private View loadingText;
    private View statsRow;
    private TextView statsSummary;
    private View progress;
    private View messageCard;
    private TextView messageText;
    private View importHashesButton;
    private View importDomainsButton;
    private View removeImportedButton;
    private View reloadButton;

    /** Pergunta "Remover itens importados?", enquanto estiver aberta. */
    private AlertDialog confirmDialog;

    public BaseFragment() {
        super(R.layout.fragment_base);
    }

    @Override
    public void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        vm = new ViewModelProvider(requireActivity()).get(MainViewModel.class);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);
        loadingText = view.findViewById(R.id.loading_text);
        statsRow = view.findViewById(R.id.stats_row);
        statsSummary = view.findViewById(R.id.stats_summary);
        progress = view.findViewById(R.id.progress);
        messageCard = view.findViewById(R.id.message_card);
        messageText = view.findViewById(R.id.message_text);
        importHashesButton = view.findViewById(R.id.import_hashes_button);
        importDomainsButton = view.findViewById(R.id.import_domains_button);
        removeImportedButton = view.findViewById(R.id.remove_imported_button);
        reloadButton = view.findViewById(R.id.reload_button);

        setStatLabel(R.id.stat_hashes, R.string.base_stat_hashes);
        setStatLabel(R.id.stat_domains, R.string.base_stat_domains);
        setStatLabel(R.id.stat_urls, R.string.base_stat_urls);

        importHashesButton.setOnClickListener(v -> pickHashList.launch(TEXT_FILES));
        importDomainsButton.setOnClickListener(v -> pickDomainList.launch(TEXT_FILES));
        removeImportedButton.setOnClickListener(v -> confirmRemoveImported());
        reloadButton.setOnClickListener(v -> vm.reloadBundled());
        view.findViewById(R.id.message_ok).setOnClickListener(v -> vm.dismissBaseMessage());

        vm.getBase().observe(getViewLifecycleOwner(), this::render);
    }

    /** Redesenha a tela a partir do estado guardado no ViewModel. */
    private void render(BaseState state) {
        ThreatDatabase.Stats stats = state.getStats();
        boolean loaded = !state.isLoading() && stats != null;
        Ui.setVisible(loadingText, !loaded);
        Ui.setVisible(statsRow, loaded);
        Ui.setVisible(statsSummary, loaded);
        Ui.setVisible(progress, !loaded || state.isBusy());

        if (loaded) {
            setStatValue(R.id.stat_hashes, stats.getHashes());
            setStatValue(R.id.stat_domains, stats.getDomains());
            setStatValue(R.id.stat_urls, stats.getUrls());

            String bundled = Ui.formatCount(stats.getTotal() - stats.getImported());
            String bundledLine = stats.getBundledDate() != null
                    ? getString(R.string.base_summary_bundled_dated, bundled, stats.getBundledDate())
                    : getString(R.string.base_summary_bundled, bundled);
            String importedLine = getString(R.string.base_summary_imported, Ui.formatCount(stats.getImported()));
            statsSummary.setText(bundledLine + "\n" + importedLine);
        }

        Ui.setVisible(messageCard, state.getMessage() != null);
        messageText.setText(state.getMessage());

        boolean idle = !state.isBusy();
        importHashesButton.setEnabled(idle);
        importDomainsButton.setEnabled(idle);
        reloadButton.setEnabled(idle);
        removeImportedButton.setEnabled(idle && stats != null && stats.getImported() > 0);
    }

    private void setStatLabel(@IdRes int boxId, @StringRes int label) {
        View box = requireView().findViewById(boxId);
        ((TextView) box.findViewById(R.id.stat_label)).setText(label);
    }

    private void setStatValue(@IdRes int boxId, int value) {
        View box = requireView().findViewById(boxId);
        ((TextView) box.findViewById(R.id.stat_value)).setText(Ui.formatCount(value));
    }

    private void confirmRemoveImported() {
        confirmDialog = new MaterialAlertDialogBuilder(requireContext())
                .setTitle(R.string.base_confirm_title)
                .setMessage(R.string.base_confirm_message)
                .setPositiveButton(R.string.action_remove, (dialog, which) -> vm.clearImported())
                .setNegativeButton(R.string.action_cancel, null)
                .show();
    }

    @Override
    public void onDestroyView() {
        super.onDestroyView();
        // fecha a pergunta se a tela for recriada (ao girar o aparelho, por exemplo)
        if (confirmDialog != null) confirmDialog.dismiss();
        confirmDialog = null;
        // as views deixam de existir; solta as referências para a memória ser liberada
        loadingText = null;
        statsRow = null;
        statsSummary = null;
        progress = null;
        messageCard = null;
        messageText = null;
        importHashesButton = null;
        importDomainsButton = null;
        removeImportedButton = null;
        reloadButton = null;
    }
}
