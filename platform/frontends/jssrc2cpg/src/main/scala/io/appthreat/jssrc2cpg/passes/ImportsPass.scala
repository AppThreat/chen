package io.appthreat.jssrc2cpg.passes

import io.appthreat.x2cpg.Imports.createImportNodeAndLink
import io.appthreat.x2cpg.X2Cpg
import io.appthreat.x2cpg.passes.frontend.XImportsPass
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.{Call, Identifier, Literal}
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.language.operatorextension.OpNodes.Assignment

/** This pass creates `IMPORT` nodes by looking for calls to `require`. `IMPORT` nodes are linked to
  * existing dependency nodes, or, if no suitable dependency node exists, a dependency node is
  * created.
  *
  * The `importedEntity` written here is the '''bare specifier''' (the unquoted `require(...)`
  * argument, e.g. `require('vue')` → `"vue"`, `require('./bar.js')` → `"./bar.js"`). This differs
  * from ESM imports, which `AstForDeclarationsCreator` records as `"<package>:<name>"`; consumers
  * (see `XImportResolverPass.optionalResolveImport`) must handle both shapes.
  *
  * Note: `importCallToPart` deliberately skips `var ...` assignments (those import nodes are
  * already created during AST creation), so a `require` bound with `var` yields one IMPORT node
  * while one bound with `const`/`let` yields two (AST-creation + this pass) for the same call.
  *
  * A dynamic `import('./x')` of a relative specifier gets an `IMPORT` node too, bound to what the
  * awaited module is assigned to, so that calls through it reach the project file. Dynamic imports
  * of packages are left as they are.
  *
  * TODO Dependency node creation is still missing.
  */
class ImportsPass(cpg: Cpg) extends XImportsPass(cpg):

  override protected val importCallName: String = "require"

  override def generateParts(): Array[(Call, Assignment)] =
      super.generateParts() ++ cpg.call.nameExact("import").flatMap(dynamicImportToPart).toArray

  override protected def importCallToPart(x: Call): Iterator[(Call, Assignment)] =
      x.inAssignment.codeNot("var .*").map(y => (x, y))

  private def dynamicImportToPart(x: Call): Iterator[(Call, Assignment)] =
    val isRelative = x.argumentOption(1).exists {
        case literal: Literal => X2Cpg.stripQuotes(literal.code).startsWith(".")
        case _                => false
    }
    if !isRelative then Iterator.empty
    else
      // `x = await import(..)`: the module is what is awaited
      x.astParent match
        case await: Call if await.name == "<operator>.await" =>
            await.inAssignment.filter(_.source == await).map(y => (x, y))
        case _ => Iterator.empty

  /** A destructured dynamic import (`const { a } = await import('./x')`) binds names of the module,
    * as `import { a } from './x'` does, so each gets the node an ESM import has.
    */
  override def runOnPart(diffGraph: DiffGraphBuilder, part: (Call, Assignment)): Unit =
    val (call, assignment) = part
    val names              = destructuredNames(call, assignment)
    if names.isEmpty then super.runOnPart(diffGraph, part)
    else
      names.foreach { (member, local) =>
          createImportNodeAndLink(
            s"${importedEntityFromCall(call)}:$member",
            local,
            Some(call),
            diffGraph
          )
      }

  /** The members a dynamic import is destructured into, with the local each is bound to. */
  private def destructuredNames(call: Call, assignment: Assignment): List[(String, String)] =
    val temporary = assignment.target.code
    if call.name != "import" || !temporary.startsWith("_tmp") then Nil
    else
      assignment.astSiblings.isCall.nameExact("<operator>.assignment").l.flatMap { sibling =>
          (sibling.argumentOption(1), sibling.argumentOption(2)) match
            case (Some(local: Identifier), Some(access: Call))
                if access.name == "<operator>.fieldAccess" &&
                    access.argumentOption(1).exists(_.code == temporary) =>
                access.argumentOption(2).map(member => member.code -> local.name)
            case _ => None
      }

  override protected def importedEntityFromCall(call: Call): String =
      X2Cpg.stripQuotes(call.argument(1).code)
end ImportsPass
