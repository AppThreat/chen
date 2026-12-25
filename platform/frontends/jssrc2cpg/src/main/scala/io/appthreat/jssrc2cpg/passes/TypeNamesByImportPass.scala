package io.appthreat.jssrc2cpg.passes

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.PropertyNames
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.passes.CpgPass
import io.shiftleft.semanticcpg.language.*

/** Names the types the frontend wrote by the imports of the file that writes them. A declared or
  * checker type is the name as written (`Cache`, `Lru`, `LRUCache`), which means something only in
  * that file: read from another file, as the return of a method or the type of a member is, it
  * names nothing, or a class of the project that happens to share it. A name that stands for a type
  * of a package becomes `package:Name`.
  */
class TypeNamesByImportPass(cpg: Cpg) extends CpgPass(cpg):

  private val typeNames = new ProjectTypeNames(cpg)

  override def run(builder: DiffGraphBuilder): Unit =
      cpg.file.l.sortBy(_.name).foreach { file =>
          file.ast.foreach {
              case n @ (_: Identifier | _: Local | _: Call | _: MethodParameterIn | _: Member |
                  _: MethodReturn) =>
                  val written = n.property(PropertyNames.TYPE_FULL_NAME, Defines.Any)
                  // a name that is qualified already is left as it is
                  if written != Defines.Any && !written.contains(':') then
                    typeNames.packageTypeOf(file.name, written).foreach(qualified =>
                        builder.setNodeProperty(n, PropertyNames.TYPE_FULL_NAME, qualified)
                    )
              case _ =>
          }
      }
