package com.example.klin_kercher.ui;

import com.example.klin_kercher.core.file.FileAnalysis;

/**
 * Estado da tela "Arquivos". O objeto nunca muda: cada alteração cria uma cópia
 * (métodos {@code with…}), e a tela é redesenhada a partir da cópia nova.
 */
public final class FileState {

    private final boolean running;
    private final String fileName;
    private final long bytesRead;
    private final Long totalBytes;
    private final FileAnalysis result;
    private final String error;

    /** Estado inicial: nenhum arquivo escolhido. */
    public FileState() {
        this(false, null, 0, null, null, null);
    }

    private FileState(boolean running, String fileName, long bytesRead, Long totalBytes, FileAnalysis result,
                      String error) {
        this.running = running;
        this.fileName = fileName;
        this.bytesRead = bytesRead;
        this.totalBytes = totalBytes;
        this.result = result;
        this.error = error;
    }

    /** Um arquivo acabou de ser escolhido e a leitura vai começar. */
    public static FileState starting() {
        return new FileState(true, null, 0, null, null, null);
    }

    /** Há uma leitura em andamento. */
    public boolean isRunning() {
        return running;
    }

    /** Nome do arquivo em leitura; null enquanto ainda não foi descoberto. */
    public String getFileName() {
        return fileName;
    }

    public long getBytesRead() {
        return bytesRead;
    }

    /** Tamanho do arquivo; null quando o aplicativo de origem não informa. */
    public Long getTotalBytes() {
        return totalBytes;
    }

    /** Resultado da última análise concluída; null se não houver. */
    public FileAnalysis getResult() {
        return result;
    }

    /** Mensagem de erro a mostrar; null se não houver. */
    public String getError() {
        return error;
    }

    public FileState withFile(String name, Long size) {
        return new FileState(running, name, bytesRead, size, result, error);
    }

    public FileState withBytesRead(long read) {
        return new FileState(running, fileName, read, totalBytes, result, error);
    }

    public FileState finished(FileAnalysis analysis) {
        return new FileState(false, fileName, analysis.getSize(), totalBytes, analysis, error);
    }

    /** A leitura parou (por erro ou cancelamento) com a mensagem informada. */
    public FileState failed(String message) {
        return new FileState(false, fileName, bytesRead, totalBytes, result, message);
    }
}
