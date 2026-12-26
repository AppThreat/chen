package io.appthreat.x2cpg.utils

import org.slf4j.LoggerFactory

import java.nio.file.{Files, Path}
import java.util.concurrent.atomic.AtomicBoolean
import scala.util.Try

/** The one check every on-disk cache makes before it writes. A source tree can be read-only (a
  * mounted volume, a container layer), and the default cache directory lies inside it. Such a run
  * still reads the entries that are there, stores nothing, and says so once, however many caches
  * the run opens.
  */
object CacheDirectories:

  private val logger = LoggerFactory.getLogger(getClass)
  private val warned = new AtomicBoolean(false)

  /** Creates `dir` and says whether entries can be written into it. */
  def prepare(dir: Path): Boolean =
    val usable = Try(Files.createDirectories(dir)).isSuccess && Files.isWritable(dir)
    if usable then AtomicWrites.sweepStale(dir)
    else if warned.compareAndSet(false, true) then
      logger.warn(
        s"The cache directory $dir cannot be written, so nothing new is cached. " +
            "Name a writable directory with --cache-dir to keep a cache."
      )
    usable
