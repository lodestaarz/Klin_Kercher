package com.example.klin_kercher.ui.screens;

import android.os.Bundle;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.view.KeyEvent;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.view.inputmethod.EditorInfo;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.fragment.app.Fragment;
import androidx.lifecycle.ViewModelProvider;

import com.example.klin_kercher.R;
import com.example.klin_kercher.core.Finding;
import com.example.klin_kercher.core.Strings;
import com.example.klin_kercher.core.Verdict;
import com.example.klin_kercher.core.url.ParsedUrl;
import com.example.klin_kercher.core.url.UrlAnalysis;
import com.example.klin_kercher.ui.LinkState;
import com.example.klin_kercher.ui.MainViewModel;
import com.example.klin_kercher.ui.components.Ui;
import com.example.klin_kercher.ui.components.VerdictViews;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.textfield.TextInputEditText;
import com.google.android.material.textfield.TextInputLayout;

import java.util.ArrayList;
import java.util.List;

/** Aba "Links": o usuário cola um link ou uma mensagem e vê o resultado da análise. */
public class LinksFragment extends Fragment {

    private MainViewModel vm;

    private TextInputLayout inputLayout;
    private TextInputEditText input;
    private MaterialButton analyzeButton;
    private View progress;
    private View nothingFoundCard;
    private TextView resultsCount;
    private LinearLayout results;
    private View howtoCard;

    /** Resultados que estão desenhados na tela, para não redesenhar à toa a cada letra digitada. */
    private List<UrlAnalysis> shownResults;

    public LinksFragment() {
        super(R.layout.fragment_links);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);
        vm = new ViewModelProvider(requireActivity()).get(MainViewModel.class);

        inputLayout = view.findViewById(R.id.input_layout);
        input = view.findViewById(R.id.input);
        analyzeButton = view.findViewById(R.id.analyze_button);
        progress = view.findViewById(R.id.progress);
        nothingFoundCard = view.findViewById(R.id.nothing_found_card);
        resultsCount = view.findViewById(R.id.results_count);
        results = view.findViewById(R.id.results);
        howtoCard = view.findViewById(R.id.howto_card);
        shownResults = null;

        // O campo mostra várias linhas, mas diz ao teclado que é de uma linha só:
        // assim o teclado oferece a tecla "Ir" no lugar da quebra de linha.
        input.setRawInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        input.setOnEditorActionListener((v, actionId, event) -> {
            // "Ir" do teclado da tela, ou Enter de um teclado físico (como o do emulador)
            boolean enterKey = event != null && event.getKeyCode() == KeyEvent.KEYCODE_ENTER
                    && event.getAction() == KeyEvent.ACTION_DOWN;
            if (actionId != EditorInfo.IME_ACTION_GO && !enterKey) return false;
            analyze();
            return true;
        });
        input.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {
            }

            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {
            }

            @Override
            public void afterTextChanged(Editable s) {
                vm.onLinkInputChange(s.toString());
            }
        });
        inputLayout.setEndIconOnClickListener(v -> vm.clearLinks());

        view.findViewById(R.id.paste_button).setOnClickListener(v -> {
            String text = Ui.readClipboardText(requireContext());
            if (!Strings.isNullOrBlank(text)) {
                vm.onLinkInputChange(text);
                analyze();
            }
        });
        analyzeButton.setOnClickListener(v -> analyze());

        vm.getLinks().observe(getViewLifecycleOwner(), this::render);
    }

    private void analyze() {
        Ui.hideKeyboard(input);
        input.clearFocus();
        vm.analyzeLinks();
    }

    /** Redesenha a tela a partir do estado guardado no ViewModel. */
    private void render(LinkState state) {
        String text = state.getInput();
        CharSequence typed = input.getText();
        if (typed == null || !text.contentEquals(typed)) {
            // o texto veio de fora do campo: colado, compartilhado por outro app ou apagado pelo "Limpar"
            input.setText(text);
            input.setSelection(input.length());
        }
        inputLayout.setEndIconVisible(!text.isEmpty());
        analyzeButton.setEnabled(!Strings.isBlank(text) && !state.isRunning());
        Ui.setVisible(progress, state.isRunning());
        Ui.setVisible(nothingFoundCard, state.isNothingFound());

        List<UrlAnalysis> list = state.getResults();
        if (list != shownResults) {
            shownResults = list;
            results.removeAllViews();
            LayoutInflater inflater = getLayoutInflater();
            for (UrlAnalysis result : list) results.addView(createResultCard(inflater, results, result, false));
        }
        Ui.setVisible(results, !list.isEmpty());
        Ui.setVisible(resultsCount, list.size() > 1);
        resultsCount.setText(getString(R.string.links_found_count, list.size()));
        Ui.setVisible(howtoCard, list.isEmpty() && !state.isRunning() && !state.isNothingFound());
    }

    /**
     * Cria o cartão com o resultado de um link (layout item_url_result).
     *
     * @param nested true para o cartão do site de destino, mostrado dentro do cartão do link original
     */
    private View createResultCard(LayoutInflater inflater, ViewGroup parent, UrlAnalysis result, boolean nested) {
        View card = inflater.inflate(R.layout.item_url_result, parent, false);
        VerdictViews.bindBanner(card.findViewById(R.id.verdict_banner), result.getVerdict(), nested);

        ParsedUrl parsed = result.getParsed();
        TextView siteLabel = card.findViewById(R.id.site_label);
        siteLabel.setText(nested ? R.string.result_site_destination : R.string.result_site_analyzed);
        TextView siteHost = card.findViewById(R.id.site_host);
        siteHost.setText(parsed != null ? parsed.getUnicodeHost() : result.getInput());
        TextView siteUrl = card.findViewById(R.id.site_url);
        Ui.setVisible(siteUrl, parsed != null);
        if (parsed != null) siteUrl.setText(parsed.display());

        String brand = result.getOfficialBrand();
        Ui.setVisible(card.findViewById(R.id.official_badge), brand != null);
        if (brand != null) {
            TextView officialText = card.findViewById(R.id.official_text);
            officialText.setText(getString(R.string.result_official, brand));
        }

        // "redireciona" e "domínio oficial" já aparecem em outras partes do cartão
        List<Finding> shown = new ArrayList<>();
        for (Finding f : result.getFindings()) {
            if (!f.getCode().equals("REDIRECT") && !f.getCode().equals("OFFICIAL_DOMAIN")) shown.add(f);
        }
        UrlAnalysis target = result.getRedirect();
        LinearLayout findings = card.findViewById(R.id.findings);
        Ui.setVisible(card.findViewById(R.id.findings_divider), !shown.isEmpty());
        Ui.setVisible(findings, !shown.isEmpty());
        Ui.setVisible(card.findViewById(R.id.no_signals), shown.isEmpty() && target == null);
        VerdictViews.showFindings(findings, shown);

        boolean redirects = target != null;
        Ui.setVisible(card.findViewById(R.id.redirect_divider), redirects);
        Ui.setVisible(card.findViewById(R.id.redirect_title), redirects);
        // avisa quando o veredito do cartão ficou mais grave por causa do destino
        boolean worseTarget = redirects
                && target.getVerdict().ordinal() > Verdict.from(result.getFindings()).ordinal();
        Ui.setVisible(card.findViewById(R.id.redirect_note), worseTarget);
        ViewGroup redirectContainer = card.findViewById(R.id.redirect_container);
        Ui.setVisible(redirectContainer, redirects);
        if (redirects) {
            redirectContainer.addView(createResultCard(inflater, redirectContainer, target, true));
        }
        return card;
    }

    @Override
    public void onDestroyView() {
        super.onDestroyView();
        // as views deixam de existir; solta as referências para a memória ser liberada
        inputLayout = null;
        input = null;
        analyzeButton = null;
        progress = null;
        nothingFoundCard = null;
        resultsCount = null;
        results = null;
        howtoCard = null;
        shownResults = null;
    }
}
