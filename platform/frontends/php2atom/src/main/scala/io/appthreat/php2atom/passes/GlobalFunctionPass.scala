package io.appthreat.php2atom.passes

import io.appthreat.dataflowengineoss.semantics.PhpFrameworkSemantics
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.PropertyNames
import io.shiftleft.codepropertygraph.generated.nodes.Call
import io.shiftleft.passes.CpgPass
import io.shiftleft.semanticcpg.language.*

/** Names the function that an unqualified call in a namespace runs. `esc_html($x)` in the namespace
  * `Acme` is `Acme\esc_html` if there is such a function, and the global `esc_html` otherwise.
  * Which one is known only once every file is read.
  *
  * The global one has to be defined in the project or be a function of a framework that the
  * analysis knows by name. Any other may be in a package that is not part of the project, in the
  * namespace.
  */
class GlobalFunctionPass(cpg: Cpg) extends CpgPass(cpg):

  override def run(diffGraph: DiffGraphBuilder): Unit =
    val defined = cpg.method.fullName.map(_.toLowerCase).toSet
    val global  = defined ++ PhpFrameworkSemantics.globalFunctionNames
    cpg.call
        .filter(isUnqualifiedInNamespace)
        .filter(call =>
            global.contains(call.name.toLowerCase) &&
                !defined.contains(call.methodFullName.toLowerCase)
        )
        .foreach(call =>
            diffGraph.setNodeProperty(call, PropertyNames.METHOD_FULL_NAME, call.name)
        )

  /** A qualified call, or one of a function that `use function` imports, has the namespace in its
    * code.
    */
  private def isUnqualifiedInNamespace(call: Call): Boolean =
      call.methodFullName.length > call.name.length + 1 &&
          call.methodFullName.endsWith(s"\\${call.name}") &&
          call.code.startsWith(s"${call.name}(")
end GlobalFunctionPass
