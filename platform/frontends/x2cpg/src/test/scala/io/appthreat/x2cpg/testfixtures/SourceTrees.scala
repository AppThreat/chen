package io.appthreat.x2cpg.testfixtures

import better.files.File

import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermission

/** Helpers for tests about what a run does to the tree it analyses. */
object SourceTrees:

  /** Every file and directory under `root` with its size and modification time. */
  def snapshot(root: File): Map[String, (Long, Long)] =
      root.listRecursively.map { f =>
        val size = if f.isRegularFile then f.size else 0L
        root.relativize(f).toString -> (size, Files.getLastModifiedTime(f.path).toMillis)
      }.toMap

  /** Runs `body` while nothing under `root` can be written. */
  def readOnly[T](root: File)(body: => T): T =
    val all = root :: root.listRecursively.toList
    all.foreach(_.removePermission(PosixFilePermission.OWNER_WRITE))
    try body
    finally all.foreach(_.addPermission(PosixFilePermission.OWNER_WRITE))
