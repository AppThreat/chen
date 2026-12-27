package io.appthreat.ruby2atom

import better.files.File
import io.appthreat.ruby2atom.testfixtures.RbAstGenProgram
import io.appthreat.x2cpg.testfixtures.SourceTrees
import io.shiftleft.semanticcpg.language.*
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

/** `cacheDir` moves the rbastgen output cache out of the analysed tree. */
class RubyCacheDirTests extends AnyWordSpec with Matchers:

  private def build(input: File, cacheDir: Option[File]): List[String] =
    RbAstGenProgram.assumeAvailable()
    val out  = File.newTemporaryFile("rbcachedir", ".atom")
    val base = Config().withInputPath(input.pathAsString).withOutputPath(out.pathAsString)
    try
      val cpg = new Ruby2Atom().createCpg(
        cacheDir.map(d => base.withCacheDir(d.pathAsString)).getOrElse(base)
      ).get
      try cpg.method.internal.name.l.sorted
      finally cpg.close()
    finally out.delete(swallowIOExceptions = true)

  private def project(dir: File): File =
    dir.createDirectories()
    (dir / "a.rb").write("def foo(x)\n  x\nend\n")
    dir

  "ruby2atom with a cache directory" should {

      "leave the analysed tree alone and serve the second run from the cache" in
          File.usingTemporaryDirectory("rbcachedir") { work =>
            val input  = project(work / "input")
            val cache  = work / "cache"
            val before = SourceTrees.snapshot(input)

            val cold = build(input, Some(cache))
            cold should contain("foo")
            SourceTrees.snapshot(input) shouldBe before

            // a changed name in the stored output shows that the second run read it
            val entry = (cache / "astgen").list.filter(_.isDirectory).toList
            entry should have size 1
            val json = entry.head.listRecursively.filter(_.name == "a.rb.json").toList.head
            json.write(json.contentAsString.replace("\"foo\"", "\"oof\""))
            build(input, Some(cache)) should contain("oof")
            SourceTrees.snapshot(input) shouldBe before
          }

      "keep the parse of two projects apart in one cache directory" in
          File.usingTemporaryDirectory("rbcacheshared") { work =>
            val cache = work / "cache"
            build(project(work / "first"), Some(cache))
            build(project(work / "second"), Some(cache))
            (cache / "astgen").list.count(_.isDirectory) shouldBe 2
          }

      "analyse a read-only tree without one" in
          File.usingTemporaryDirectory("rbreadonly") { work =>
            val input = project(work / "input")
            SourceTrees.readOnly(input) {
                build(input, None) should contain("foo")
                (input / ".chen").exists shouldBe false
            }
          }
  }
end RubyCacheDirTests
