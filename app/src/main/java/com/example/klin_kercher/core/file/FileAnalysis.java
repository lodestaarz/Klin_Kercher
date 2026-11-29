package com.example.klin_kercher.core.file;

import com.example.klin_kercher.core.FileHashes;
import com.example.klin_kercher.core.Finding;
import com.example.klin_kercher.core.Verdict;

import java.util.List;

/** Resultado da análise de um arquivo. */
public final class FileAnalysis {

    private final String fileName;
    private final long size;
    private final FileHashes hashes;
    private final RealType realType;
    private final String extension;
    private final List<Finding> findings;
    private final Verdict verdict;
    private final int innerEntries;

    FileAnalysis(String fileName, long size, FileHashes hashes, RealType realType, String extension,
                 List<Finding> findings, Verdict verdict, int innerEntries) {
        this.fileName = fileName;
        this.size = size;
        this.hashes = hashes;
        this.realType = realType;
        this.extension = extension;
        this.findings = findings;
        this.verdict = verdict;
        this.innerEntries = innerEntries;
    }

    public String getFileName() {
        return fileName;
    }

    /** Tamanho em bytes. */
    public long getSize() {
        return size;
    }

    public FileHashes getHashes() {
        return hashes;
    }

    /** Tipo descoberto pelo conteúdo, não pelo nome. */
    public RealType getRealType() {
        return realType;
    }

    /** Extensão do nome, em minúsculas; "" se não houver. */
    public String getExtension() {
        return extension;
    }

    /** Sinais encontrados, do mais grave ao menos grave. */
    public List<Finding> getFindings() {
        return findings;
    }

    public Verdict getVerdict() {
        return verdict;
    }

    /** Quantidade de itens internos, quando é um ZIP/APK/Office. */
    public int getInnerEntries() {
        return innerEntries;
    }
}
