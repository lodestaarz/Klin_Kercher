package com.example.klin_kercher.ui.components;

import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.drawable.GradientDrawable;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.annotation.ColorInt;
import androidx.annotation.DrawableRes;
import androidx.core.content.ContextCompat;

import com.example.klin_kercher.R;
import com.example.klin_kercher.core.Finding;
import com.example.klin_kercher.core.Severity;
import com.example.klin_kercher.core.Verdict;

import java.util.List;

/**
 * Desenha o veredito e a lista de sinais, do mesmo jeito nas telas de links e de arquivos.
 * As cores vêm de res/values/colors.xml (e values-night, no tema escuro).
 */
public final class VerdictViews {

    private VerdictViews() {
    }

    @DrawableRes
    public static int icon(Verdict verdict) {
        switch (verdict) {
            case SEM_SINAIS: return R.drawable.ic_verdict_safe;
            case SUSPEITO: return R.drawable.ic_verdict_warning;
            default: return R.drawable.ic_verdict_danger;
        }
    }

    /** Cor forte do veredito, para ícones e textos de destaque. */
    @ColorInt
    public static int strongColor(Context context, Verdict verdict) {
        switch (verdict) {
            case SEM_SINAIS: return ContextCompat.getColor(context, R.color.verdict_safe_strong);
            case SUSPEITO: return ContextCompat.getColor(context, R.color.verdict_warn_strong);
            default: return ContextCompat.getColor(context, R.color.verdict_danger_strong);
        }
    }

    /** Cor suave do veredito, para o fundo da faixa. */
    @ColorInt
    public static int containerColor(Context context, Verdict verdict) {
        switch (verdict) {
            case SEM_SINAIS: return ContextCompat.getColor(context, R.color.verdict_safe_container);
            case SUSPEITO: return ContextCompat.getColor(context, R.color.verdict_warn_container);
            default: return ContextCompat.getColor(context, R.color.verdict_danger_container);
        }
    }

    /** Cor do texto escrito sobre {@link #containerColor}. */
    @ColorInt
    public static int onContainerColor(Context context, Verdict verdict) {
        switch (verdict) {
            case SEM_SINAIS: return ContextCompat.getColor(context, R.color.verdict_safe_on_container);
            case SUSPEITO: return ContextCompat.getColor(context, R.color.verdict_warn_on_container);
            default: return ContextCompat.getColor(context, R.color.verdict_danger_on_container);
        }
    }

    @ColorInt
    public static int severityColor(Context context, Severity severity) {
        switch (severity) {
            case CRITICO:
            case ALTO:
                return ContextCompat.getColor(context, R.color.verdict_danger_strong);
            case MEDIO:
            case BAIXO:
                return ContextCompat.getColor(context, R.color.verdict_warn_strong);
            default:
                return ContextCompat.getColor(context, R.color.klin_on_surface_variant);
        }
    }

    /**
     * Preenche a faixa colorida (layout view_verdict_banner).
     *
     * @param compact versão menor, sem a frase de resumo, usada para o destino de um redirecionamento
     */
    public static void bindBanner(View banner, Verdict verdict, boolean compact) {
        Context context = banner.getContext();
        int onContainer = onContainerColor(context, verdict);

        GradientDrawable background = new GradientDrawable();
        background.setColor(containerColor(context, verdict));
        background.setCornerRadius(Ui.dp(context, compact ? 14 : 20));
        banner.setBackground(background);
        int horizontal = Ui.dp(context, 16);
        int vertical = Ui.dp(context, compact ? 10 : 16);
        banner.setPadding(horizontal, vertical, horizontal, vertical);

        ImageView icon = banner.findViewById(R.id.verdict_icon);
        icon.setImageResource(icon(verdict));
        icon.setImageTintList(ColorStateList.valueOf(strongColor(context, verdict)));
        ViewGroup.LayoutParams iconSize = icon.getLayoutParams();
        iconSize.width = Ui.dp(context, compact ? 28 : 40);
        iconSize.height = iconSize.width;
        icon.setLayoutParams(iconSize);

        TextView label = banner.findViewById(R.id.verdict_label);
        label.setTextAppearance(compact ? R.style.TextAppearance_Klin_Verdict_Compact : R.style.TextAppearance_Klin_Verdict);
        label.setTextColor(onContainer);
        label.setText(verdict.getLabel());

        TextView summary = banner.findViewById(R.id.verdict_summary);
        summary.setTextColor(onContainer);
        summary.setText(verdict.getSummary());
        Ui.setVisible(summary, !compact);
    }

    /** Mostra os sinais em {@code container}, um embaixo do outro (layout item_finding). */
    public static void showFindings(LinearLayout container, List<Finding> findings) {
        Context context = container.getContext();
        LayoutInflater inflater = LayoutInflater.from(context);
        container.removeAllViews();
        for (Finding finding : findings) {
            View item = inflater.inflate(R.layout.item_finding, container, false);
            int color = severityColor(context, finding.getSeverity());

            GradientDrawable dot = new GradientDrawable();
            dot.setShape(GradientDrawable.OVAL);
            dot.setColor(color);
            item.findViewById(R.id.finding_dot).setBackground(dot);

            TextView severity = item.findViewById(R.id.finding_severity);
            severity.setText(finding.getSeverity().getLabel().toUpperCase(Ui.PT_BR));
            severity.setTextColor(color);
            ((TextView) item.findViewById(R.id.finding_title)).setText(finding.getTitle());
            ((TextView) item.findViewById(R.id.finding_detail)).setText(finding.getDetail());
            container.addView(item);
        }
    }
}
