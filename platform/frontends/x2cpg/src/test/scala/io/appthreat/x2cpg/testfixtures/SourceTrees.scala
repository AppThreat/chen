package io.appthreat.x2cpg.testfixtures

import better.files.File
import org.scalatest.Assertions

import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermission

/** Helpers for tests about what a run does to the tree it analyses. */
object SourceTrees extends Assertions:

  /** Every file and directory under `root` with its size and modification time. */
  def snapshot(root: File): Map[String, (Long, Long)] =
      root.listRecursively.map { f =>
        val size = if f.isRegularFile then f.size else 0L
        root.relativize(f).toString -> (size, Files.getLastModifiedTime(f.path).toMillis)
      }.toMap

  /** Runs `body` while nothing under `root` can be written. The test is canceled where taking the
    * permission away does not do that: on Windows, and for root.
    */
  def readOnly[T](root: File)(body: => T): T =
    assume(!scala.util.Properties.isWin, "a directory has no write permission to remove")
    val all = root :: root.listRecursively.toList
    all.foreach(_.removePermission(PosixFilePermission.OWNER_WRITE))
    try
      assume(!Files.isWritable(root.path), "this user can write everywhere")
      body
    finally all.foreach(_.addPermission(PosixFilePermission.OWNER_WRITE))
end SourceTrees
