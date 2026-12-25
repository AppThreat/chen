package io.appthreat.x2cpg.frontendspecific.ruby2atom

import io.appthreat.x2cpg.Imports.createImportNodeAndLink
import io.appthreat.x2cpg.X2Cpg.stripQuotes
import io.shiftleft.codepropertygraph.generated.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.passes.ForkJoinParallelCpgPass
import io.shiftleft.semanticcpg.language.*

class ImportsPass(cpg: Cpg) extends ForkJoinParallelCpgPass[Call](cpg):

  override def generateParts(): Array[Call] =
    val requires = cpg.call.nameExact(ImportsPass.ImportCallNames.toSeq*).isStatic.l
    // `autoload :Name, "path"` imports the path, its second argument
    val autoloads = cpg.call
        .nameExact(ImportsPass.AutoloadCallNames.toSeq*)
        .isStatic
        .filter(_.argument.argumentIndexGt(0).size == 2)
        .l
    (requires ++ autoloads).toArray

  override def runOnPart(diffGraph: DiffGraphBuilder, call: Call): Unit =
    val arguments =
        if ImportsPass.AutoloadCallNames.contains(call.name) then call.argument.argumentIndex(2)
        else call.argument
    val importedEntity = stripQuotes(arguments.isLiteral.code.l match
      case s :: _ => s
      case _      => ""
    )
    val importNode = createImportNodeAndLink(importedEntity, importedEntity, Some(call), diffGraph)
    if call.name == "require_all" then importNode.isWildcard(true)
end ImportsPass

object ImportsPass:
  val ImportCallNames: Set[String] = Set("require", "load", "require_relative", "require_all")

  /** Calls that load the file their second argument names when a constant is first used. */
  val AutoloadCallNames: Set[String] = Set("autoload", "autoload_relative")
