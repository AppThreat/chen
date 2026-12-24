package io.appthreat.javasrc2cpg.typesolvers

import com.github.javaparser.resolution.TypeSolver
import io.appthreat.javasrc2cpg.Config
import io.appthreat.javasrc2cpg.passes.AstCreationPass
import io.appthreat.javasrc2cpg.typesolvers.noncaching.JdkJarTypeSolver
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.semanticcpg.language.*
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

import java.nio.file.{Files, Paths}

/** A native image on a machine without a JDK knows no type of `java.lang`. The files stay in the
  * graph all the same, with the types that the code itself shows.
  */
class NoJdkTests extends AnyWordSpec with Matchers:

  private val source =
      """package demo;
        |
        |import java.util.List;
        |
        |public class Owner extends Person {
        |    private String city = "none";
        |
        |    public Owner(String city) { this.city = city; }
        |
        |    public String show(List<String> names) {
        |        String first = "a" + names.get(0);
        |        log("found {}", first);
        |        return "owner " + first.trim();
        |    }
        |}
        |""".stripMargin

  private def withGraph[T](jdkHome: String)(check: Cpg => T): T =
    val dir = Files.createTempDirectory("no-jdk")
    Files.writeString(dir.resolve("Owner.java"), source)
    val cpg = Cpg.emptyCpg
    try
      val config = Config().withInputPath(dir.toString).withJdkPath(jdkHome)
      val pass = new AstCreationPass(config, cpg):
        override protected def jdkSolvers(jdk: Option[JdkJarTypeSolver]): List[TypeSolver] = Nil
      pass.createAndApply()
      check(cpg)
    finally cpg.close()

  "a file whose JDK types are unknown" should {
      for (label, home) <- List("no JDK path" -> "", "a path without a JDK" -> "/no/such/jdk") do
        s"stay in the graph with $label" in withGraph(home) { cpg =>
          cpg.method.name("show").size shouldBe 1
          cpg.method.name("<init>").size shouldBe 1
          cpg.call.name("log").argument.isLiteral.typeFullName.l shouldBe List("java.lang.String")
        }
  }

  "the search for an installed JDK" should {
      val home = Paths.get(System.getProperty("java.home"))

      "take the first home with readable classes" in {
          val empty = Files.createTempDirectory("not-a-jdk")
          val found = JdkJarTypeSolver.fromInstalledJdk(List(empty, home))
          found.get.knownPackagePrefixes should contain("java.lang")
          JdkJarTypeSolver.fromInstalledJdk(List(empty)) shouldBe None
      }
  }
end NoJdkTests
