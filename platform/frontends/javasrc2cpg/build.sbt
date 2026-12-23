name := "javasrc2cpg"

BareBuildSyntax.dependsOn(Projects.dataflowengineoss, Projects.x2cpg % "compile->compile;test->test")

libraryDependencies ++= Seq(
  "io.appthreat"           %% "cpg2"                          % Versions.cpg,
  "com.github.javaparser"   % "javaparser-symbol-solver-core" % "3.28.2",
  "org.scalatest"          %% "scalatest"                     % Versions.scalatest % Test,
  "org.projectlombok"       % "lombok"                        % "1.18.48",
  "org.scala-lang.modules" %% "scala-parallel-collections"    % Versions.scalaParallel,
  "org.scala-lang.modules" %% "scala-parser-combinators"      % "2.5.0",
  "net.lingala.zip4j"       % "zip4j"                         % "2.12.0"
)

enablePlugins(JavaAppPackaging, LauncherJarPlugin)
trapExit                      := false
Global / onChangedBuildSource := ReloadOnSourceChanges

lazy val packTestCode = taskKey[Unit]("Packs test code for JarTypeReader into jars.")
// uncached: the task writes jars, which a cache hit would not recreate
packTestCode := Def.uncached {
    import better.files.*
    import net.lingala.zip4j.ZipFile
    import net.lingala.zip4j.model.ZipParameters
    import net.lingala.zip4j.model.enums.{CompressionLevel, CompressionMethod}
    import java.nio.file.Paths

    val pkgRoot             = "io"
    val testClassOutputPath = target.value / ("scala-" + scalaVersion.value) / "test-classes"
    val relativeTestCodePath =
        Paths.get(pkgRoot, "chen", "javasrc2cpg", "jartypereader", "testcode")

    val jarFileRoot = target.value.toScala / "testjars"
    if (jarFileRoot.exists()) jarFileRoot.delete()
    jarFileRoot.createDirectories()

    File(testClassOutputPath.toPath.resolve(relativeTestCodePath)).list.filter(_.exists).foreach {
        testDir =>
            val tmpDir = File.newTemporaryDirectory()
            val tmpDirWithCorrectPkgStruct =
                File(tmpDir.path.resolve(relativeTestCodePath)).createDirectoryIfNotExists()
            testDir.copyToDirectory(tmpDirWithCorrectPkgStruct)
            val testRootPath = tmpDir.path.resolve(pkgRoot)

            val jarFilePath = jarFileRoot / (testDir.name + ".jar")
            if (jarFilePath.exists()) jarFilePath.delete()
            val jarFile       = new ZipFile(jarFilePath.canonicalPath)
            val zipParameters = new ZipParameters()
            zipParameters.setCompressionMethod(CompressionMethod.DEFLATE)
            zipParameters.setCompressionLevel(CompressionLevel.NORMAL)
            zipParameters.setRootFolderNameInZip(relativeTestCodePath.toString)
            jarFile.addFolder(File(testRootPath).toJava)
    }
}
packTestCode     := packTestCode.triggeredBy(Test / compile).value
githubOwner      := "appthreat"
githubRepository := "chen"
credentials +=
    Credentials(
      "GitHub Package Registry",
      "maven.pkg.github.com",
      "appthreat",
      sys.env.getOrElse("GITHUB_TOKEN", "N/A")
    )

// jartypereader test fixtures use raw types on purpose - they are what the reader is tested on
Test / compile / javacOptions += "-Xlint:-rawtypes"
