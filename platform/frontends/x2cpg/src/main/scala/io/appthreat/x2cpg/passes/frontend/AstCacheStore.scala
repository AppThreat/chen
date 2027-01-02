package io.appthreat.x2cpg.passes.frontend

import io.appthreat.x2cpg.{AstCache, AstFragment}
import io.appthreat.x2cpg.AstCache.AstBitcode
import io.appthreat.x2cpg.parse.ParseReporter
import io.appthreat.x2cpg.utils.{AtomicWrites, CacheDirectories}
import org.slf4j.{Logger, LoggerFactory}
import overflowdb.BatchedUpdate.DiffGraphBuilder
import upickle.default.*

import java.nio.file.{Files, LinkOption, Path, Paths}
import java.security.MessageDigest
import scala.util.Try

object AstCacheStore:

  /** Result of parsing a single part: the local diff graph plus any type names the frontend
    * registered in its global type table while parsing (so they can be re-registered on a cache
    * hit). `usedTypes` may be empty for frontends that do not use a global type table.
    */
  case class ParsedUnit(
    diffGraph: DiffGraphBuilder,
    usedTypes: Seq[String] = Nil
  )

  /** Keys a cache entry for one part. `identity` distinguishes parts (e.g. a relative path);
    * `content` is the bytes whose change must invalidate the entry (e.g. the file content).
    */
  case class CacheKey(identity: String, content: Array[Byte])

  /** Name of the per-project cache directory created in the project root, holding `<hash>.ast`
    * files. Modelled after `.git`: hidden, lives alongside the analyzed sources, and can be deleted
    * at any time to force a clean reparse.
    */
  val CacheDirName: String = ".chen"

  /** Resolve the effective cache directory: an explicitly configured directory takes precedence,
    * otherwise default to `<inputPath>/.chen` so that caching works automatically without any
    * configuration.
    */
  def resolveCacheDir(inputPath: String, configured: String): String =
      if configured != null && configured.nonEmpty then configured
      else Paths.get(inputPath, CacheDirName).toString
end AstCacheStore

/** Centralized AST caching, decoupled from any particular CPG pass base.
  *
  * A frontend keeps its own pass type (and thus its determinism and memory characteristics) and
  * simply calls [[process]] from `runOnPart`. This owns hashing, on-disk cache lookup/validation,
  * persistence and diff-graph population, so every frontend shares one implementation of the
  * hashing and cache format.
  *
  * Caching is keyed on each part's content (plus an optional project fingerprint), so an unchanged
  * part reuses its cached AST and a changed part is reparsed. Caches written by an incompatible
  * build are discarded and recomputed (see [[AstCache.isCompatible]]).
  *
  * @param enableAstCache
  *   whether to read/write the on-disk AST cache at all
  * @param cacheDir
  *   directory holding the `<hash>.ast` cache files
  * @param onlyAstCache
  *   when true, parse and populate the cache but do not write into the CPG (cache warming)
  * @param useFragmentCache
  *   when true, cache `<hash>.frag` fragments instead of `<hash>.ast` bitcode
  * @param trustedCacheDir
  *   true only when `cacheDir` was configured explicitly by the user. A directory at a default
  *   position under the analysed input may be committed as a symbolic link by the input's own
  *   checkout, so such a position is checked (see [[AtomicWrites.checkCacheDirectory]]) and the
  *   cache is switched off when the position is a link; the user's own configured directory is
  *   taken as the user chose it.
  * @param cacheDirAnchor
  *   the analysed input root, when the caller knows it. With it, every component of the cache
  *   directory's path below that root is checked whether or not it exists yet, so a linked `.chen`
  *   is caught even when its target already holds cache entries. Ignored when `trustedCacheDir` is
  *   true; without an anchor the check starts at the deepest existing component.
  */
class AstCacheStore(
  enableAstCacheParam: Boolean,
  cacheDir: String,
  onlyAstCache: Boolean,
  useFragmentCache: Boolean = false,
  trustedCacheDir: Boolean = false,
  cacheDirAnchor: Option[String] = None
):

  import AstCacheStore.{CacheKey, ParsedUnit}

  private val logger: Logger = LoggerFactory.getLogger(classOf[AstCacheStore])

  /** The cache directory is only usable if its parent (the project input path) actually exists as a
    * directory. A real scan always satisfies this; it guards against relative or non-existent input
    * paths, which would otherwise have the cache directory materialized in an unexpected location.
    */
  private val cacheDirParentExists: Boolean =
      Try {
          val parent = Option(Paths.get(cacheDir).getParent).getOrElse(Paths.get("."))
          Files.isDirectory(parent)
      }.getOrElse(false)

  /** Why the cache directory position was refused, when it was: a component of its path is a
    * symbolic link (so entries would be written where the link points), or a component exists and
    * is not a directory. With an anchor, every component below it is checked, existing or not;
    * without one, the walk starts at the deepest existing component. Only checked for a directory
    * at a default position; a user-configured directory is trusted.
    */
  private val cacheDirRefusal: Option[String] =
      AtomicWrites.cacheDirRefusal(Paths.get(cacheDir), trustedCacheDir, cacheDirAnchor)

  /** Caching is on only if requested by the frontend, not globally disabled via [[CacheControl]],
    * the cache directory's parent exists, and the directory's position was not refused.
    */
  private def enableAstCache: Boolean =
      enableAstCacheParam && cacheDirParentExists && cacheDirRefusal.isEmpty &&
          CacheControl.isEnabled(CacheControl.Ast)

  /** Whether this store reads or writes entries right now. When it does not, [[process]] ignores
    * its `fingerprint`, so a caller whose fingerprint costs something (it reads other files) asks
    * this first and passes an empty one.
    */
  def isUsable: Boolean = enableAstCache

  if enableAstCacheParam && cacheDirParentExists && CacheControl.isEnabled(CacheControl.Ast) then
    cacheDirRefusal.foreach { reason =>
        logger.warn(
          s"Switching the AST cache off for this run: $reason, so cache directory $cacheDir is not used"
        )
    }

  /** Whether entries can be written. A directory that cannot be written (a read-only source) is
    * still read.
    */
  private val writable: Boolean =
      enableAstCache && CacheDirectories.prepare(Paths.get(cacheDir))

  /** Whether this store writes entries right now. A caller that hands entries over through the
    * cache directory (a worker process) asks this rather than [[isUsable]].
    */
  def isWritable: Boolean = writable

  /** Cache-aware processing of a single part.
    *
    * @param diffGraph
    *   the pass's per-part diff graph to populate
    * @param cacheKey
    *   stable cache key inputs for the part, or `None` to skip caching it
    * @param fingerprint
    *   a fingerprint of everything outside the part that can influence its AST (empty for
    *   self-contained frontends; set by cross-file frontends to stay sound). Mixed into the key.
    * @param registerUsedTypes
    *   re-register type names into the frontend's global type table; called on both hit and miss so
    *   a cached run produces the same TYPE nodes as a fresh parse
    * @param createAst
    *   parse the part into a [[AstCacheStore.ParsedUnit]] (only called on a cache miss)
    * @return
    *   whether the part produced an AST, freshly or from the cache. A part whose `createAst`
    *   returns `None` (the parse failed) returns false; that is how a caller tells a file it lost
    *   from one a cache hit served (chen#255).
    */
  def process[T](
    diffGraph: DiffGraphBuilder,
    part: T,
    cacheKey: => Option[CacheKey],
    fingerprint: String,
    registerUsedTypes: Seq[String] => Unit,
    createAst: => Option[ParsedUnit]
  ): Boolean =
    val fragments = fragmentsActive
    val partHash =
        if enableAstCache then computeEntryHash(cacheKey, fingerprint, fragments) else None
    if fragments then processFragment(diffGraph, partHash, registerUsedTypes, createAst)
    else processClassic(diffGraph, partHash, registerUsedTypes, createAst)

  private val sharedValues = new SharedValues

  /** Adds a part's nodes and edges to the pass's diff. */
  private def add(part: DiffGraphBuilder, diffGraph: DiffGraphBuilder): Unit =
    sharedValues.shareIn(part)
    diffGraph.absorb(part)

  /** Fragment codec active when requested explicitly by this store or enabled globally (atom
    * `--flux` / `-Dchen.cache.fragments=true`). Read at runtime so toggling needs no frontend
    * recompile.
    */
  private def fragmentsActive: Boolean = useFragmentCache || CacheControl.useFragments

  /** Classic codec path: [[AstCache]]'s upickle bitcode (`<hash>.ast`). */
  private def processClassic[T](
    diffGraph: DiffGraphBuilder,
    partHash: Option[String],
    registerUsedTypes: Seq[String] => Unit,
    createAst: => Option[ParsedUnit]
  ): Boolean =
    loadFromCache(partHash) match
      case Some(bitcode) =>
          // Re-register types regardless of onlyAstCache so the global type table matches a
          // fresh parse; only the graph population is skipped in cache-warming mode.
          registerUsedTypes(bitcode.usedTypes)
          if !onlyAstCache then
            val staging = new DiffGraphBuilder
            AstCache.storeInDiffGraph(bitcode, staging)
            add(staging, diffGraph)
          true
      case None =>
          val parsed = createAst
          parsed.foreach { unit =>
            // On a miss the frontend already registered its types while parsing; re-registering is
            // idempotent and keeps the miss and hit paths uniform.
            registerUsedTypes(unit.usedTypes)
            partHash.foreach { hash =>
                AstCache
                    .toBitcode(unit.diffGraph)
                    .foreach(bitcode =>
                        saveToCache(bitcode.copy(usedTypes = unit.usedTypes.toList), hash)
                    )
            }
            if !onlyAstCache then add(unit.diffGraph, diffGraph)
          }
          parsed.isDefined
    end match
  end processClassic

  /** Fragment codec path: [[AstFragment]] over overflowdb2's `GraphFragmentCodec` (`<hash>.frag`).
    *
    * A hit decodes into a throwaway diff and absorbs it only on success, so a corrupt / stale
    * (schema-mismatched) entry is treated exactly like a miss - the part is reparsed and the cache
    * is rewritten - and the caller's diff graph is never left partially populated.
    */
  private def processFragment[T](
    diffGraph: DiffGraphBuilder,
    partHash: Option[String],
    registerUsedTypes: Seq[String] => Unit,
    createAst: => Option[ParsedUnit]
  ): Boolean =
    val hit =
        loadFragmentBytes(partHash).exists { bytes =>
          val staging = new DiffGraphBuilder
          AstFragment.decodeIntoDiffGraph(bytes, staging) match
            case Some(usedTypes) =>
                registerUsedTypes(usedTypes)
                if !onlyAstCache then add(staging, diffGraph)
                true
            case None => false // corrupt / incompatible -> fall through to reparse
        }
    if hit then true
    else
      val parsed = createAst
      parsed.foreach { unit =>
        registerUsedTypes(unit.usedTypes)
        partHash.foreach { hash =>
            AstFragment.encode(unit.diffGraph, unit.usedTypes).foreach(saveFragmentBytes(_, hash))
        }
        if !onlyAstCache then add(unit.diffGraph, diffGraph)
      }
      parsed.isDefined
  end processFragment

  /** A fragment's key also covers [[AstFragment.CacheRevision]]; classic `.ast` keys do not. */
  private def computeEntryHash(
    cacheKey: => Option[CacheKey],
    fingerprint: String,
    fragment: Boolean
  ): Option[String] =
      cacheKey.flatMap { key =>
          Try {
              val digest = MessageDigest.getInstance("SHA-256")
              digest.update(key.identity.getBytes("UTF-8"))
              if fingerprint.nonEmpty then digest.update(fingerprint.getBytes("UTF-8"))
              if fragment then digest.update(AstFragment.CacheRevision.getBytes("UTF-8"))
              digest.update(key.content)
              digest.digest().map("%02x".format(_)).mkString
          }.toOption
      }

  /** A run that collects the parse report reads no cache entry: a file the parser only partly read
    * is cached like any other, and a hit would skip the parser that reports it, so a warm run would
    * report less than a cold one. Entries are still written, and a run without the report is
    * unaffected.
    */
  private def readable(partHash: Option[String]): Option[String] =
      if ParseReporter.isEnabled then None else partHash

  /** The entry's bytes, or `None` when no usable entry exists. An entry that is a symbolic link (or
    * anything but a regular file) is a miss: its target, wherever the link points, is never read.
    */
  private def entryBytes(cacheFile: Path): Option[Array[Byte]] =
    val bytes = AtomicWrites.readRegular(cacheFile)
    if bytes.isEmpty && Files.exists(cacheFile, LinkOption.NOFOLLOW_LINKS) then
      logger.debug(s"Cache entry $cacheFile is not a readable regular file; treating it as a miss")
    bytes

  private def loadFromCache(partHash: Option[String]): Option[AstBitcode] =
      readable(partHash).flatMap { hash =>
        val cacheFile = Paths.get(cacheDir, s"$hash.ast")
        entryBytes(cacheFile) match
          case None => None
          case Some(entry) =>
              try
                val bitcode = readBinary[AstBitcode](entry)
                // Discard and recompute caches written by an incompatible build rather than risking a
                // corrupt graph.
                if AstCache.isCompatible(bitcode) then Some(bitcode)
                else
                  Try(Files.deleteIfExists(cacheFile))
                  None
              catch
                case e: Exception =>
                    logger.warn(
                      s"Failed to load cache $hash: ${e.getClass.getSimpleName} - ${e.getMessage}"
                    )
                    Try(Files.deleteIfExists(cacheFile))
                    None
      }

  private def saveToCache(bitcode: AstBitcode, hash: String): Unit = if writable then
    val finalPath = Paths.get(cacheDir, s"$hash.ast")
    try
      val bytes = writeBinary(bitcode)
      // Write through an unpredictable temporary that is renamed into place, so concurrent readers
      // never see a partially written entry and a link committed at the entry's name is replaced
      // rather than written through.
      AtomicWrites.bytes(finalPath, bytes)
    catch
      case e: Exception =>
          logger.warn(s"Failed to save AST cache for hash $hash: ${e.getMessage}")

  /** The cached fragment bytes for a part, or `None` if caching is off, the key is unavailable, or
    * no fragment is on disk. Used by a warm-restore build path to decide whether a whole project
    * can be reconstructed from fragments (see
    * [[io.appthreat.x2cpg.passes.linking.FragmentSplicePass]]).
    */
  def fragmentFor(cacheKey: => Option[CacheKey], fingerprint: String): Option[Array[Byte]] =
      if !enableAstCache then None
      else loadFragmentBytes(computeEntryHash(cacheKey, fingerprint, fragment = true))

  private def loadFragmentBytes(partHash: Option[String]): Option[Array[Byte]] =
      readable(partHash).flatMap { hash =>
          entryBytes(Paths.get(cacheDir, s"$hash.frag"))
      }

  private def saveFragmentBytes(bytes: Array[Byte], hash: String): Unit = if writable then
    val finalPath = Paths.get(cacheDir, s"$hash.frag")
    try
      // Same unpredictable-temporary rename as the classic entries: never open a name a checkout
      // could have pre-created as a link.
      AtomicWrites.bytes(finalPath, bytes)
    catch
      case e: Exception =>
          logger.warn(s"Failed to save fragment cache for hash $hash: ${e.getMessage}")

end AstCacheStore
