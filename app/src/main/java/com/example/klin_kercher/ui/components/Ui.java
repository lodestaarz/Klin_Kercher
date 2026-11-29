package com.example.klin_kercher.ui.components;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.os.Build;
import android.view.View;
import android.view.inputmethod.InputMethodManager;
import android.widget.Toast;

import com.example.klin_kercher.R;

import java.util.Locale;

/** Pequenas funções de apoio usadas pelas telas. */
public final class Ui {

    private Ui() {
    }

    /** Idioma usado para escrever números: 1.234 e 1,5 MB. */
    public static final Locale PT_BR = Locale.forLanguageTag("pt-BR");

    private static final String[] BYTE_UNITS = {"KB", "MB", "GB"};

    /** Tamanho de arquivo em formato legível: "512 bytes", "1,5 MB". */
    public static String formatBytes(long bytes) {
        if (bytes < 1024) return bytes + " bytes";
        double value = bytes;
        int unit = -1;
        while (value >= 1024 && unit < BYTE_UNITS.length - 1) {
            value /= 1024;
            unit++;
        }
        return String.format(PT_BR, "%.1f %s", value, BYTE_UNITS[unit]);
    }

    /** Número com separador de milhar: 1.234.567. */
    public static String formatCount(int n) {
        return String.format(PT_BR, "%,d", n);
    }

    /** Mostra ou esconde uma view (escondida, ela não ocupa espaço). */
    public static void setVisible(View view, boolean visible) {
        view.setVisibility(visible ? View.VISIBLE : View.GONE);
    }

    /** Converte dp (medida independente da tela) em pixels. */
    public static int dp(Context context, int dp) {
        return Math.round(dp * context.getResources().getDisplayMetrics().density);
    }

    public static void copyToClipboard(Context context, String label, String text) {
        ClipboardManager clipboard = (ClipboardManager) context.getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipboard == null) return;
        clipboard.setPrimaryClip(ClipData.newPlainText(label, text));
        // O Android 13 e os mais novos já mostram um aviso próprio ao copiar
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            Toast.makeText(context, context.getString(R.string.copied, label), Toast.LENGTH_SHORT).show();
        }
    }

    /** Texto que está na área de transferência; null se não houver. */
    public static String readClipboardText(Context context) {
        ClipboardManager clipboard = (ClipboardManager) context.getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipboard == null) return null;
        ClipData clip = clipboard.getPrimaryClip();
        if (clip == null || clip.getItemCount() == 0) return null;
        CharSequence text = clip.getItemAt(0).coerceToText(context);
        return text == null ? null : text.toString();
    }

    public static void hideKeyboard(View view) {
        InputMethodManager keyboard =
                (InputMethodManager) view.getContext().getSystemService(Context.INPUT_METHOD_SERVICE);
        if (keyboard != null) keyboard.hideSoftInputFromWindow(view.getWindowToken(), 0);
    }
}
