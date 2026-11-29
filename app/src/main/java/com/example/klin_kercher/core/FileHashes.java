package com.example.klin_kercher.core;

/** Hashes de um arquivo, sempre em hexadecimal minúsculo. */
public final class FileHashes {

    private final String sha256;
    private final String sha1;
    private final String md5;

    public FileHashes(String sha256, String sha1, String md5) {
        this.sha256 = sha256;
        this.sha1 = sha1;
        this.md5 = md5;
    }

    public String getSha256() {
        return sha256;
    }

    public String getSha1() {
        return sha1;
    }

    public String getMd5() {
        return md5;
    }

    @Override
    public boolean equals(Object other) {
        if (this == other) return true;
        if (!(other instanceof FileHashes)) return false;
        FileHashes o = (FileHashes) other;
        return sha256.equals(o.sha256) && sha1.equals(o.sha1) && md5.equals(o.md5);
    }

    @Override
    public int hashCode() {
        return sha256.hashCode();
    }
}
