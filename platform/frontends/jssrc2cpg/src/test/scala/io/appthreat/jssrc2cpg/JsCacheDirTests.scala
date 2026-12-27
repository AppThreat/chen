package io.appthreat.jssrc2cpg

import better.files.File
import _root_.io.appthreat.x2cpg.passes.frontend.CacheControl
import _root_.io.appthreat.x2cpg.testfixtures.SourceTrees
import _root_.io.shiftleft.semanticcpg.language.*
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

import java.nio.file.Files
import java.nio.file.attribute.FileTime

/** `cacheDir` moves the astgen output cache and the AST fragments out of the analysed tree. */
class JsCacheDirTests extends AnyWordSpec with Matchers:

  private def build(input: File, cacheDir: Option[File]): List[String] =
    val out  = File.newTemporaryFile("jscachedir", ".atom")
    val base = Config().withInputPath(input.pathAsString).withOutputPath(out.pathAsString)
    try
      val cpg = new JsSrc2Cpg().createCpg(
        cacheDir.map(d => base.withCacheDir(d.pathAsString)).getOrElse(base)
      ).get
      try cpg.method.internal.name.l.sorted
      finally cpg.close()
    finally out.delete(swallowIOExceptions = true)

  private def withFragments[T](body: => T): T =
    CacheControl.enableFragments()
    try body
    finally CacheControl.disableFragments()

  private def project(dir: File): File =
    dir.createDirectories()
    (dir / "a.js").write("function foo(x) { return bar(x); }\n")
    (dir / "b.js").write("function bar(y) { return y + 1; }\n")
    dir

  private def files(dir: File): Set[String] =
      dir.listRecursively.filter(_.isRegularFile)
          .map(f => dir.relativize(f).toString.replace('\\', '/')).toSet

  "jssrc2cpg with a cache directory" should {

      "leave the analysed tree alone and serve the second run from the cache" in
          File.usingTemporaryDirectory("jscachedir") { work =>
              withFragments {
                  val input  = project(work / "input")
                  val cache  = work / "cache"
                  val before = SourceTrees.snapshot(input)

                  val cold = build(input, Some(cache))
                  SourceTrees.snapshot(input) shouldBe before
                  val entries = files(cache)
                  entries.count(_.startsWith("astgen/")) should be > 0
                  entries.count(_.endsWith(".frag")) shouldBe 2

                  // a hit reads an entry and leaves it as it is, a miss writes it again
                  val past = FileTime.fromMillis(0)
                  entries.foreach(e => Files.setLastModifiedTime((cache / e).path, past))
                  build(input, Some(cache)) shouldBe cold
                  files(cache) shouldBe entries
                  entries.filter(_.endsWith(".frag")).foreach { e =>
                      Files.getLastModifiedTime((cache / e).path) shouldBe past
                  }
                  SourceTrees.snapshot(input) shouldBe before
              }
          }

      "keep the parse of two projects apart in one cache directory" in
          File.usingTemporaryDirectory("jscacheshared") { work =>
            val cache  = work / "cache"
            val first  = project(work / "first")
            val second = project(work / "second")
            build(first, Some(cache))
            build(second, Some(cache))
            // equal sources at two paths are two entries: astgen's output names its input
            (cache / "astgen").list.count(_.isDirectory) shouldBe 2
          }

      "analyse a read-only tree without one" in
          File.usingTemporaryDirectory("jsreadonly") { work =>
              withFragments {
                  val input = project(work / "input")
                  SourceTrees.readOnly(input) {
                      (build(input, None) should contain).allOf("foo", "bar")
                      (input / ".chen").exists shouldBe false
                  }
              }
          }
  }
end JsCacheDirTests
