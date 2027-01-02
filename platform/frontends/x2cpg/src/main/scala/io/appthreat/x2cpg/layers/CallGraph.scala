package io.appthreat.x2cpg.layers

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.Languages
import io.shiftleft.passes.CpgPassBase
import io.shiftleft.semanticcpg.language.*
import io.appthreat.x2cpg.passes.callgraph.{
    DynamicCallLinker,
    FunctionPointerCallLinker,
    MethodRefLinker,
    PhpCallLinker,
    RubyBlockLinker,
    StaticCallLinker
}
import io.shiftleft.semanticcpg.layers.{LayerCreator, LayerCreatorContext, LayerCreatorOptions}

object CallGraph:
  val overlayName: String = "callgraph"
  val description: String = "Call graph layer"
  def defaultOpts         = new LayerCreatorOptions()

  def passes(cpg: Cpg): Iterator[CpgPassBase] =
      Iterator(
        new MethodRefLinker(cpg),
        new StaticCallLinker(cpg),
        // PHP resolves methods by its own rules
        if cpg.metaData.language.headOption.contains(Languages.PHP) then new PhpCallLinker(cpg)
        else new DynamicCallLinker(cpg),
        new FunctionPointerCallLinker(cpg)
      ) ++ Option.when(cpg.metaData.language.headOption.contains(Languages.RUBYSRC))(
        new RubyBlockLinker(cpg)
      )

class CallGraph extends LayerCreator:
  override val overlayName: String     = CallGraph.overlayName
  override val description: String     = CallGraph.description
  override val dependsOn: List[String] = List(TypeRelations.overlayName)

  override def create(context: LayerCreatorContext, storeUndoInfo: Boolean): Unit =
    val cpg = context.cpg
    CallGraph.passes(cpg).zipWithIndex.foreach { case (pass, index) =>
        runPass(pass, context, storeUndoInfo, index)
    }

  // LayerCreators need one-arg constructor, because they're called by reflection from io.appthreat.console.Run
  def this(optionsUnused: LayerCreatorOptions) = this()
