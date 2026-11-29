# Klin Kercher

Detetive de links e arquivos para Android. **Funciona 100% offline**: o app não tem permissão
de internet, e nada do que você verifica sai do aparelho.

O projeto é **Java + XML**, o formato clássico do Android Studio: telas em arquivos de layout XML,
código em Java, Material 3 no visual. (A versão anterior era Kotlin + Jetpack Compose.)

## Situação atual

| Parte | Estado |
|---|---|
| Análise de links (`core/url/`) | Pronta, com testes |
| Análise de arquivos (`core/file/`) | Pronta, com testes |
| Importação de listas (`core/importer/`) | Pronta, com testes |
| Base local SQLite (`data/`) | Pronta. Com testes para rodar no aparelho (`app/src/androidTest`) |
| Telas em XML + Fragments: Links, Arquivos e Base local (`ui/`, `res/layout/`) | Prontas. Ainda não rodaram num aparelho |
| Tema claro e escuro, barra inferior no celular e lateral em telas largas | Pronto (`res/values`, `res/values-night`, `res/layout-w600dp`) |
| "Compartilhar com Klin Kercher", "Abrir com" e menu "Verificar link" | Prontos (manifesto + `MainActivity`) |
| Permissão INTERNET removida explicitamente | Pronto (`AndroidManifest.xml`) |
| Ícone do app com o logo do detetive | Pronto (ícone adaptativo + monocromático) |
| Script para baixar listas reais (`tools/atualizar_base.py`) | Pronto. Testado com arquivos locais; os downloads reais não foram testados |

### O que foi verificado, e como

- **Os 51 testes automáticos passam** (os 45 originais, convertidos, mais 6 novos), compilados em Java 11,
  o mesmo nível do projeto.
- **A lógica em Java dá os mesmos resultados que a original em Kotlin.** As duas versões analisaram o mesmo
  conjunto de cerca de 33 mil entradas (8.645 links, 1.307 arquivos, listas, textos de mensagens) e as
  respostas foram comparadas linha a linha. As únicas diferenças são as correções listadas em
  [Correções feitas na conversão](#correções-feitas-na-conversão).
- **O código das telas, do ViewModel e do SQLite foi conferido pelo compilador Java**, mas contra um esboço
  da API do Android escrito à mão, porque o ambiente onde a conversão foi feita não tinha o Android SDK.
  Isso pega erros de sintaxe e de tipos no código do app; não garante que cada chamada à API do Android
  esteja certa.
- **Os recursos XML foram conferidos por script**: todos são XML válido, toda referência (`@string/…`,
  `@drawable/…`, `@style/…`) existe, e todo `R.id` usado numa tela existe no layout daquela tela.
- **Os comandos SQL** da base foram executados num SQLite de verdade.

### O que ainda falta

**Gerar o APK pelo Gradle e rodar num celular ou emulador.** Isso nunca foi feito, nem nesta versão nem na
anterior, e é o primeiro passo no Android Studio. É onde podem aparecer ajustes de API ou de layout que só
o Android SDK e uma tela de verdade mostram. Depois que o app abrir, rode também os testes de
`app/src/androidTest`, que exercitam a base SQLite no aparelho.

## Como rodar

1. Abra a pasta `Klin_Kercher` no Android Studio e aguarde o *Gradle Sync*.
2. *(Opcional, mas recomendado)* Baixe listas reais de ameaças. Veja **Atualizar a base** abaixo.
3. Rode o app (▶) num celular ou emulador com Android 8.0 ou mais novo.

### Testes automáticos

- **No computador** (lógica de análise): botão direito em `app/src/test` → **Run Tests**,
  ou no terminal `./gradlew test` (no Windows, `gradlew test`).
- **No aparelho** (base SQLite): com um celular ou emulador conectado, botão direito em
  `app/src/androidTest` → **Run Tests**, ou `./gradlew connectedAndroidTest`.

### Endereços para testar no app

| Cole na aba Links | Resultado esperado |
|---|---|
| `https://login.golpe-exemplo.test/entrar` | Perigoso: está na lista local (domínio fictício) |
| `https://nubnak.com.br` | Perigoso: nome parecido com Nubank |
| `https://g00gle.com` | Perigoso: números no lugar de letras |
| `https://nubank-seguranca.xyz/atualizar` | Perigoso: usa a marca sem ser o site oficial |
| `https://mercadolivre.com.br.ofertas.shop` | Perigoso: endereço oficial usado como disfarce |
| `https://www.bb.com.br@golpe.example.com` | Perigoso: truque do @ |
| `http://3232235777/` | Perigoso: IP disfarçado |
| `https://www.google.com/url?q=https://nubank-seguranca.xyz` | Perigoso: analisa o destino do redirecionamento |
| `https://bit.ly/abc` | Suspeito: encurtador esconde o destino |
| `https://www.nubank.com.br` | Nenhum sinal de risco (domínio oficial) |

Para a aba Arquivos, crie um arquivo de texto com a linha de teste
[EICAR](https://www.eicar.org/download-anti-malware-testfile/). Ele é inofensivo e o app deve acusá-lo.

## O que o app detecta

**Links** (`core/url/UrlAnalyzer.java`)
- Domínios e endereços da base local, incluindo subdomínios.
- Imitação de marcas (cerca de 60, com foco em bancos, governo e serviços brasileiros, em `BrandCatalog.java`):
  nome da marca dentro de outro domínio, erros de digitação (nubnak), números no lugar de letras
  (g00gle, paypa1) e letras de outros alfabetos que imitam as nossas (nubаnk com "а" cirílico).
- Endereço oficial usado como começo do link (`mercadolivre.com.br.ofertas.shop`).
- Truques: @ no endereço, IP disfarçado (decimal, hexadecimal ou octal), nome codificado com %xx,
  encurtadores, download de `.apk`/`.exe`, terminações gratuitas ou muito usadas em golpes, porta
  incomum, `http` sem cadeado, `javascript:` e `data:`.
- Redirecionamentos (`google.com/url?q=`, `l.facebook.com/l.php?u=`…): o destino também é
  analisado, até 3 níveis.
- Extrai os links de uma mensagem inteira (até 5 por vez).

**Arquivos** (`core/file/`)
- SHA-256, SHA-1 e MD5 calculados numa única leitura e comparados com a base local.
- Tipo real pelo conteúdo, não pelo nome: programa disfarçado (`fatura.pdf` que é um `.exe`),
  APK com nome de imagem, página HTML com nome de PDF.
- Extensão dupla (`boleto.pdf.apk`) e caractere que inverte o nome (`fdp.exe` → `exe.pdf`).
- Macros do Office (docx/xlsx/pptx e doc/xls/ppt antigos) e macros Excel 4.0.
- JavaScript em PDF, `/Launch` e anexos embutidos.
- ZIP com programa dentro e ZIP protegido por senha.
- SVG com código e o arquivo de teste EICAR.

## Atualizar a base

A base que vem no projeto é **mínima de propósito**: só o EICAR e dois domínios fictícios `.test`.
Para embutir listas reais, rode **no computador**, de dentro da pasta do projeto:

```
python3 tools/atualizar_base.py          # macOS / Linux
py tools\atualizar_base.py               # Windows
```

Fontes baixadas: **MalwareBazaar** (hashes recentes), **URLhaus** (links de malware no ar) e
**OpenPhish** (phishing). Os arquivos vão para `app/src/main/assets/base/`. Depois, compile o
app de novo: na próxima abertura ele carrega a base nova.

- Se o abuse.ch pedir chave: crie uma gratuita em https://auth.abuse.ch/ e rode com `--chave SUA_CHAVE`.
- Se preferir baixar pelo navegador: salve os arquivos como `malwarebazaar.csv`, `urlhaus.txt` e
  `openphish.txt` numa pasta e rode com `--de-pasta CAMINHO_DA_PASTA`.
- `--limpar` volta para a base mínima.
- Confira os termos de uso de cada fonte antes de distribuir o app.

Na aba **Base local** do app também dá para importar listas `.txt`/`.csv` direto no celular.

O script continua em Python: ele roda no computador, antes de compilar, e não faz parte do app.

## Estrutura

```
app/src/main/java/com/example/klin_kercher/
├── MainActivity.java        navegação entre as abas; recebe "Compartilhar", "Abrir com" e "Verificar link"
├── core/                    Java puro, sem Android (testável com JUnit)
│   ├── Finding, Severity, Verdict, ThreatLookup…   sinais, gravidade, veredito, interface da base
│   ├── Strings.java         funções de texto usadas pelos analisadores
│   ├── url/                 leitura de endereços, marcas, alfabetos, análise de links
│   ├── file/                leitura única com hashes, tipo real, análise de arquivos
│   └── importer/            leitura de listas (hashes, hosts, AdBlock, CSV, URLs)
├── data/                    SQLite (ThreatDatabase), listas embutidas (BundledBase)
└── ui/
    ├── MainViewModel.java   estado das três telas; roda as análises fora da thread principal
    ├── LinkState, FileState, BaseState   o que cada tela mostra num dado momento
    ├── screens/             LinksFragment, FilesFragment, BaseFragment (uma classe por aba)
    └── components/          faixa de veredito, lista de sinais, formatação
app/src/main/res/
├── layout/                  activity_main, fragment_links/files/base e as peças reutilizadas (view_*, item_*)
├── layout-w600dp/           activity_main para telas largas (navegação na lateral)
├── values/                  cores, tema, estilos e todos os textos da interface (strings.xml)
├── values-night/            cores do tema escuro
├── menu/main_nav.xml        as três abas
└── drawable/                ícones e fundos
app/src/main/assets/base/    listas embutidas (geradas pelo script)
app/src/test/                testes da lógica (rodam no computador)
app/src/androidTest/         testes da base SQLite (rodam no aparelho)
tools/atualizar_base.py      baixa as listas públicas
```

### Como as telas funcionam

1. `MainActivity` mostra o cabeçalho e a barra de navegação, e troca o Fragment conforme a aba.
2. Cada Fragment só **desenha**: lê um objeto de estado (`LinkState`, `FileState` ou `BaseState`) e
   mostra ou esconde as partes do seu layout XML. Os toques do usuário viram chamadas ao `MainViewModel`.
3. `MainViewModel` guarda os estados em `LiveData` e roda as análises em segundo plano. Quando um estado
   muda, o Fragment que o observa é redesenhado. Como o ViewModel sobrevive à rotação da tela, uma
   análise em andamento não se perde.

### De Kotlin para Java: o que virou o quê

| Antes (Kotlin) | Agora (Java) |
|---|---|
| Telas em Jetpack Compose (`@Composable`) | Layouts XML + um `Fragment` por aba |
| `NavigationSuiteScaffold` | `BottomNavigationView` (celular) e `NavigationRailView` (tela larga) |
| `StateFlow` + `collectAsState` | `LiveData` + `observe` |
| Corrotinas (`viewModelScope`, `Dispatchers.IO`) | `ExecutorService` + `Handler` da thread principal |
| `data class` com `copy()` | Classes imutáveis com métodos `with…` |
| Tema em código (`Theme.kt`, `Color.kt`) | `themes.xml`, `colors.xml` e `styles.xml` |
| Textos da interface dentro do código | `res/values/strings.xml` |
| `Brand(nome, …, keywords = …)` | `Brand.named(nome, …).keywords(…).build()` |

Bibliotecas: saíram Kotlin, Compose e corrotinas; entraram AppCompat 1.8.0, Material 1.14.0,
Activity 1.13.0, Fragment 1.9.1 e Lifecycle 2.11.0 (últimas versões estáveis em 13/11/2026, em
`gradle/libs.versions.toml`). O plugin do Android (AGP 9.4.1) e o Gradle (9.6.0) são os mesmos de antes.

### Correções feitas na conversão

O comportamento é o da versão Kotlin, com estas exceções, todas intencionais:

- **Endereços com acento não ganham mais o aviso "muitos hífens"** (nem "nome muito longo") por engano.
  Por dentro, `pão.com.br` vira `xn--po-sia.com.br`, e esses hífens eram contados. Na prática,
  `http://pão.com.br` saía como "Suspeito" sem motivo. Agora vale o nome como aparece na tela.
- **Links tirados de uma mensagem** perdem a pontuação final também depois de um parêntese:
  `(veja https://exemplo.com/a.)` resulta em `https://exemplo.com/a`, sem o ponto.
- **Decodificação de `%xx`**: sequências inválidas como `%-1` ficam como estão (antes viravam um byte
  estranho), e emojis não são mais corrompidos.
- **Limpar o campo durante uma análise de links** descarta o resultado que ainda estava a caminho.
- Na mensagem de "mistura de alfabetos", os nomes dos alfabetos saem sempre na mesma ordem.
- Com um teclado físico (como no emulador), Enter no campo de link inicia a análise.

Também saíram do projeto a pasta `app/src/main/.idea` e o arquivo `main.iml`, sobras de quando
`src/main` foi aberta como se fosse um projeto à parte.

## Limites (vale explicar no trabalho)

- **Não é um antivírus completo.** A verificação por hash só reconhece arquivos que já estão na
  base. Um vírus novo, ou um arquivo modificado em um único byte, tem outro hash.
- As heurísticas de link podem errar: um site legítimo pouco conhecido que usa o nome de uma marca
  pode aparecer como suspeito, e um golpe com nome neutro (sem marca) só é pego se estiver na base.
- Encurtadores não são abertos, porque isso exigiria internet.
- PDFs com objetos compactados podem esconder JavaScript da busca simples.

## Antes de publicar

- O identificador do app ainda é o de exemplo, `com.example.klin_kercher`. A Play Store não aceita
  `com.example`; troque `namespace` e `applicationId` em `app/build.gradle.kts` (e o nome do pacote das
  classes) por um seu.
- O backup automático do Android está ligado e inclui a base local, com as listas importadas pelo
  usuário. O app não guarda histórico do que foi verificado. Se preferir que nada vá para o backup,
  ponha `android:allowBackup="false"` no manifesto.
- Se o build de *release* reclamar de `packageScope`, a documentação do Android manda acrescentar
  `android.r8.gradual.support=true` ao `gradle.properties`. O bloco `optimization` de
  `app/build.gradle.kts` veio do modelo do Android Studio e não foi alterado.

## Próximo passo possível: consulta online (opcional)

Os objetivos originais citam o **Google Safe Browsing** e o **VirusTotal**. Isso continua viável,
mas exige devolver a permissão INTERNET e abrir mão do "100% offline". A arquitetura já está preparada:
basta criar outra implementação de `ThreatLookup` (em `core/ThreatLookup.java`) que consulte a API, e
usá-la depois da análise local, só quando o usuário tocar em "Consultar online".
