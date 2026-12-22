package com.chipa.alpinetty

import android.content.Context
import android.system.Os
import java.io.File

object RootfsManager {

    fun ensureExtracted(context: Context): File {
        val rootfsDir = File(context.filesDir, "alpine")
        val binBusybox = File(rootfsDir, "bin/busybox")

        if (binBusybox.exists()) {
            return rootfsDir
        }

        if (rootfsDir.exists()) {
            rootfsDir.deleteRecursively()
        }
        rootfsDir.mkdirs()

        val tempTar = File(context.cacheDir, "alpine.tgz")
        context.assets.open("alpine.tgz").use { input ->
            tempTar.outputStream().use { output ->
                input.copyTo(output)
            }
        }

        // Usar /system/bin/tar de Android Toybox para preservar symlinks y permisos
        val process = ProcessBuilder(
            "/system/bin/tar",
            "-xzf",
            tempTar.absolutePath,
            "-C",
            rootfsDir.absolutePath
        ).redirectErrorStream(true).start()

        val exitCode = process.waitFor()
        tempTar.delete()

        if (exitCode != 0 && !binBusybox.exists()) {
            val out = process.inputStream.bufferedReader().readText()
            throw RuntimeException("Error extrayendo rootfs (exit=$exitCode): $out")
        }

        // Asegurar permisos de ejecucion en binarios clave
        Os.chmod(binBusybox.absolutePath, 493) // 0755
        File(rootfsDir, "sbin/apk").takeIf { it.exists() }?.let {
            Os.chmod(it.absolutePath, 493)
        }

        // Configurar DNS publico para que 'apk update' funcione sin root
        val etcDir = File(rootfsDir, "etc").apply { mkdirs() }
        File(etcDir, "resolv.conf").writeText("nameserver 8.8.8.8\nnameserver 1.1.1.1\n")

        // En Android (unprivileged user), apk falla al intentar hacer chown() en un rootfs no-root
        // Si queremos usar apk sin chroot real, deshabilitamos scripts/permisos o usamos fakeroot si hace falta,
        // pero primero aseguramos los directorios base:
        File(rootfsDir, "root").mkdirs()
        File(rootfsDir, "tmp").mkdirs()

        return rootfsDir
    }
}
