package io.appthreat.pysrc2cpg

import better.files.File
import io.appthreat.x2cpg.PythonDepsMode
import io.appthreat.x2cpg.testfixtures.SourceTrees
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.semanticcpg.language.*
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

/** The python AST cache honours `cacheDir` the way the C/C++ and PHP frontends do.
  *
  * The default cache location is `<input>/.chen`, i.e. INSIDE the analysed tree. A caller analysing
  * a tree it must not write into - a checked-in test fixture, a read-only checkout - redirects the
  * fragments with `withCacheDir`; until this existed the python frontend had no override at all and
  * always littered the input directory.
  */
class Py2CpgCacheDirTests extends AnyWordSpec with Matchers:

  private def analyseInto(
    input: File,
    out: File,
    cacheDir: Option[String],
    deps: PythonDepsMode = PythonDepsMode.Disabled
  ): Unit = analyse(input, out, cacheDir, deps).close()

  private def analyse(
    input: File,
    out: File,
    cacheDir: Option[String],
    deps: PythonDepsMode = PythonDepsMode.Disabled
  ): Cpg =
    val base = Py2CpgOnFileSystemConfig()
        .withInputPath(input.pathAsString)
        .withOutputPath(out.pathAsString)
        .withPythonDeps(deps)
    val config = cacheDir.map(base.withCacheDir).getOrElse(base)
    new Py2CpgOnFileSystem().createCpg(config).get

  "Py2CpgOnFileSystem with a configured cacheDir" should {

      "write AST fragments under the configured directory, not <input>/.chen" in {
          File.usingTemporaryDirectory("chen-cachedir-in-") { input =>
              File.usingTemporaryDirectory("chen-cachedir-out-") { cacheDir =>
                (input / "app.py").write("def main():\n    return 1\n")
                val out = File.newTemporaryFile("cachedir-", ".odb")
                try
                  // The configured path IS the cache root: cache files (.ast entries, or
                  // .frag fragments in the fragment mode) land directly inside it.
                  analyseInto(input, out, Some(cacheDir.pathAsString))
                  cacheDir.list.nonEmpty shouldBe true
                  // Nothing was written into the analysed tree.
                  (input / ".chen").exists shouldBe false
                finally out.delete(swallowIOExceptions = true)
              }
          }
      }

      "default to <input>/.chen when no cacheDir is configured" in {
          File.usingTemporaryDirectory("chen-cachedir-default-") { input =>
            (input / "app.py").write("def main():\n    return 2\n")
            val out = File.newTemporaryFile("cachedir-default-", ".odb")
            try
              analyseInto(input, out, None)
              (input / ".chen").exists shouldBe true
            finally out.delete(swallowIOExceptions = true)
          }
      }

      "keep the dependency fragments under it too" in {
          File.usingTemporaryDirectory("chen-cachedir-deps-") { work =>
            val input  = dependencyProject(work / "input")
            val cache  = work / "cache"
            val out    = work / "out.odb"
            val before = SourceTrees.snapshot(input)
            analyseInto(input, out, Some(cache.pathAsString), PythonDepsMode.Stubs)
            (cache / "pydeps").listRecursively.count(_.isRegularFile) should be > 0
            SourceTrees.snapshot(input) shouldBe before
          }
      }

      "not mix equal files that two projects name differently in one cache directory" in {
          File.usingTemporaryDirectory("chen-cachedir-shared-") { work =>
            val cache = work / "cache"
            def methods(name: String, packaged: Boolean): List[String] =
              val input = (work / name).createDirectories()
              // the same file at the same path, which an `__init__.py` names `pkg.mod` and
              // its absence `src.pkg.mod`
              (input / "src" / "pkg").createDirectories()
              (input / "src" / "pkg" / "mod.py").write("def f():\n    return 1\n")
              if packaged then (input / "src" / "pkg" / "__init__.py").write("")
              val cpg = analyse(input, work / s"$name.odb", Some(cache.pathAsString))
              try cpg.method.nameExact("f").fullName.l
              finally cpg.close()
            val plain    = methods("plain", packaged = false)
            val packaged = methods("packaged", packaged = true)
            methods("plain-again", packaged = false) shouldBe plain
            methods("packaged-again", packaged = true) shouldBe packaged
            packaged should not be plain
          }
      }

      "analyse a read-only tree without one" in {
          File.usingTemporaryDirectory("chen-readonly-") { work =>
            val input = dependencyProject(work / "input")
            val out   = work / "out.odb"
            SourceTrees.readOnly(input) {
                val cpg = analyse(input, out, None, PythonDepsMode.Stubs)
                try cpg.method.nameExact("main", "helper").name.l.sorted shouldBe List(
                      "helper",
                      "main"
                    )
                finally cpg.close()
                (input / ".chen").exists shouldBe false
            }
          }
      }
  }

  /** A project that imports one package of its virtual environment. */
  private def dependencyProject(dir: File): File =
    dir.createDirectories()
    (dir / "app.py").write("from dep import helper\n\ndef main():\n    return helper()\n")
    val site = (dir / ".venv" / "lib" / "python3.12" / "site-packages" / "dep").createDirectories()
    (site / "__init__.py").write("def helper():\n    return 1\n")
    dir
end Py2CpgCacheDirTests
