package com.example.klin_kercher;

import android.content.ClipData;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.view.View;

import androidx.activity.EdgeToEdge;
import androidx.annotation.IdRes;
import androidx.annotation.NonNull;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.IntentCompat;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.fragment.app.Fragment;
import androidx.fragment.app.FragmentManager;
import androidx.lifecycle.ViewModelProvider;

import com.example.klin_kercher.core.Strings;
import com.example.klin_kercher.ui.MainViewModel;
import com.example.klin_kercher.ui.Tab;
import com.example.klin_kercher.ui.screens.BaseFragment;
import com.example.klin_kercher.ui.screens.FilesFragment;
import com.example.klin_kercher.ui.screens.LinksFragment;
import com.google.android.material.bottomnavigation.BottomNavigationView;
import com.google.android.material.navigation.NavigationBarView;

/**
 * Única Activity do app. Mostra o cabeçalho, a navegação entre as três abas
 * (cada aba é um Fragment) e recebe o que chega de outros aplicativos.
 */
public class MainActivity extends AppCompatActivity {

    private MainViewModel vm;
    /** Barra inferior nos celulares; barra lateral em telas largas (layout-w600dp). */
    private NavigationBarView nav;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        EdgeToEdge.enable(this);
        setContentView(R.layout.activity_main);

        vm = new ViewModelProvider(this).get(MainViewModel.class);
        nav = findViewById(R.id.nav);
        applyWindowInsets();

        nav.setOnItemSelectedListener(item -> {
            vm.selectTab(tabOf(item.getItemId()));
            return true;
        });
        vm.getTab().observe(this, this::showTab);

        // Ao girar a tela a Activity é recriada; o pedido original não deve ser analisado de novo.
        if (savedInstanceState == null) handleIncoming(getIntent());
    }

    @Override
    protected void onNewIntent(@NonNull Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleIncoming(intent);
    }

    // ------------------------------------------------------------ navegação

    /** Mostra a aba escolhida e marca o item correspondente na barra de navegação. */
    private void showTab(Tab tab) {
        nav.getMenu().findItem(menuItemOf(tab)).setChecked(true);

        FragmentManager fragments = getSupportFragmentManager();
        if (fragments.findFragmentByTag(tab.name()) != null) return; // já está na tela
        fragments.beginTransaction()
                .setReorderingAllowed(true)
                .replace(R.id.fragment_container, createFragment(tab), tab.name())
                .commit();
    }

    private static Fragment createFragment(Tab tab) {
        switch (tab) {
            case FILES: return new FilesFragment();
            case BASE: return new BaseFragment();
            default: return new LinksFragment();
        }
    }

    @IdRes
    private static int menuItemOf(Tab tab) {
        switch (tab) {
            case FILES: return R.id.nav_files;
            case BASE: return R.id.nav_base;
            default: return R.id.nav_links;
        }
    }

    private static Tab tabOf(@IdRes int menuItem) {
        // (ids de recursos não são constantes, por isso não dá para usar switch aqui)
        if (menuItem == R.id.nav_files) return Tab.FILES;
        if (menuItem == R.id.nav_base) return Tab.BASE;
        return Tab.LINKS;
    }

    /**
     * O app desenha a tela inteira, inclusive atrás das barras do sistema. Aqui o conteúdo é afastado
     * da barra de status, da barra de navegação do Android e do teclado, para nada ficar encoberto.
     */
    private void applyWindowInsets() {
        boolean bottomBar = nav instanceof BottomNavigationView;
        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.root), (root, insets) -> {
            Insets bars = insets.getInsets(
                    WindowInsetsCompat.Type.systemBars() | WindowInsetsCompat.Type.displayCutout());
            Insets keyboard = insets.getInsets(WindowInsetsCompat.Type.ime());
            boolean keyboardOpen = keyboard.bottom > bars.bottom;
            if (bottomBar) {
                // com o teclado aberto, a barra de abas sai de cena para sobrar espaço para o conteúdo
                nav.setVisibility(keyboardOpen ? View.GONE : View.VISIBLE);
                nav.setPadding(0, 0, 0, bars.bottom);
                root.setPadding(bars.left, bars.top, bars.right, keyboardOpen ? keyboard.bottom : 0);
            } else {
                root.setPadding(bars.left, bars.top, bars.right, Math.max(bars.bottom, keyboard.bottom));
            }
            return WindowInsetsCompat.CONSUMED;
        });
    }

    // ------------------------------------------------- pedidos de outros apps

    /**
     * Trata o que chega de outros apps:
     *  - "Compartilhar" texto/link → aba Links
     *  - "Compartilhar" arquivo ou "Abrir com" → aba Arquivos
     *  - Menu de seleção de texto ("Verificar link") → aba Links
     */
    private void handleIncoming(Intent intent) {
        if (intent == null || intent.getAction() == null) return;
        switch (intent.getAction()) {
            case Intent.ACTION_SEND: {
                Uri stream = sharedFile(intent);
                if (stream != null) {
                    vm.analyzeFile(stream);
                    break;
                }
                CharSequence text = intent.getCharSequenceExtra(Intent.EXTRA_TEXT);
                if (text == null) text = intent.getStringExtra(Intent.EXTRA_SUBJECT);
                analyzeText(text);
                break;
            }
            case Intent.ACTION_PROCESS_TEXT:
                analyzeText(intent.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT));
                break;
            case Intent.ACTION_VIEW: {
                Uri data = intent.getData();
                if (data != null && ("content".equals(data.getScheme()) || "file".equals(data.getScheme()))) {
                    vm.analyzeFile(data);
                }
                break;
            }
            default:
                break;
        }
    }

    private void analyzeText(CharSequence text) {
        if (text != null && !Strings.isBlank(text.toString())) vm.analyzeSharedText(text.toString());
    }

    /** Arquivo anexado a um pedido de "Compartilhar"; null se o pedido só trouxer texto. */
    private static Uri sharedFile(Intent intent) {
        Uri extra = IntentCompat.getParcelableExtra(intent, Intent.EXTRA_STREAM, Uri.class);
        if (extra != null) return extra;
        ClipData clip = intent.getClipData();
        return clip != null && clip.getItemCount() > 0 ? clip.getItemAt(0).getUri() : null;
    }
}
