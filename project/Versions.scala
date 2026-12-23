/* reads version declarations from /build.sbt so that we can declare them in one place */
object Versions {
    val cpg: String           = parseVersion("cpgVersion")
    // the runtime must match the code generator in project/meta-build.sbt
    val antlr: String         = org.antlr.v4.Tool.VERSION
    val cfr                   = "0.152"
    val scalatest             = "3.2.20"
    val cats                  = "3.6.3"
    val json4s                = "4.0.7"
    val gradleTooling         = "8.10.1"
    val circe                 = "0.14.17"
    val requests              = "0.9.3"
    val upickle               = "4.4.3"
    val commonsCompress       = "1.27.1"
    val typeSafeConfig        = "1.4.10"
    val versionSort           = "1.0.17"
    val scalaParallel         = "1.3.0"
    val ZeroturnaroundVersion = "1.17"
    val osLib                 = "0.11.10"
    val logback               = "1.5.38"

    private def parseVersion(key: String): String = {
        val versionRegexp = s""".*val $key[ ]+=[ ]?"(.*?)"""".r
        val versions: List[String] = scala.io.Source
            .fromFile("build.sbt")
            .getLines()
            .filter(_.contains(s"val $key"))
            .collect { case versionRegexp(version) => version }
            .toList
        assert(
          versions.size == 1,
          s"""unable to extract $key from build.sbt, expected exactly one line like `val $key= "0.0.0-SNAPSHOT"`."""
        )
        versions.head
    }

}
