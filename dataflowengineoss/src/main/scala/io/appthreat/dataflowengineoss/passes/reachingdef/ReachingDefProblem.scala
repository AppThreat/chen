package io.appthreat.dataflowengineoss.passes.reachingdef

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.{EdgeTypes, Operators}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.ArgumentBinding
import io.shiftleft.semanticcpg.utils.MemberAccess.{isFieldAccess, isGenericMemberAccessName}
import org.slf4j.{Logger, LoggerFactory}

import scala.collection.{Set, mutable}

/** The variables defined/used in the reaching def problem can all be represented via nodes in the
  * graph, however, that's pretty confusing because it is then unclear that variables and nodes are
  * actually two separate domains. To make the definition domain visible, we use the type alias
  * `Definition`. From a computational standpoint, this is not necessary, but it greatly improves
  * readability.
  */
object Definition:
  def fromNode(node: StoredNode, nodeToNumber: Map[StoredNode, Int]): Definition =
      nodeToNumber(node)

object ReachingDefProblem:
  def create(method: Method): DataFlowProblem[StoredNode, mutable.BitSet] =
    val flowGraph = new ReachingDefFlowGraph(method)
    val transfer  = new OptimizedReachingDefTransferFunction(flowGraph)
    val init      = new ReachingDefInit(transfer.gen)
    def meet: (mutable.BitSet, mutable.BitSet) => mutable.BitSet =
        (x: mutable.BitSet, y: mutable.BitSet) => x.union(y)

    new DataFlowProblem[StoredNode, mutable.BitSet](
      flowGraph,
      transfer,
      meet,
      init,
      true,
      mutable.BitSet()
    )

/** The control flow graph as viewed by the data flow solver.
  */
class ReachingDefFlowGraph(val method: Method) extends FlowGraph[StoredNode]:

  val entryNode: StoredNode = method
  val exitNode: StoredNode  = method.methodReturn

  private val params           = method.parameter.sortBy(_.index)
  private val firstParam       = params.headOption
  private val lastParam        = params.lastOption
  private val firstOutputParam = firstParam.flatMap(_.asOutput.headOption)
  private val lastOutputParam  = method.parameter.sortBy(_.index).asOutput.lastOption

  private val isPhp  = ArgumentBinding.isPhp(method)
  private val isRuby = ArgumentBinding.isRuby(method)

  /** The nodes before the exit. All of them are known for PHP, where a method may return early in
    * one place and write a property of its object in another, and those that can be reached for
    * Ruby, where a method ends at an early `return` or `next` as well as at its end. For other
    * languages it is one of them.
    */
  private val lastActualCfgNodes: List[StoredNode] =
      if isPhp then exitNode._cfgIn.l
      else if isRuby then
        val reached = method.reversePostOrder.map(_.id).toSet
        exitNode._cfgIn.filter(n => reached.contains(n.id)).toList
      else exitNode._cfgIn.nextOption().toList

  val allNodesReversePostOrder: List[StoredNode] =
      List(entryNode) ++ method.parameter.toList ++ method.reversePostOrder.toList.filter(x =>
          x.id != entryNode.id && x.id != exitNode.id
      ) ++ method.parameter.asOutput.toList ++ List(exitNode)

  // Membership test by node id (matching the id-based comparison used above). Using a `List`'s
  // `contains` here was O(N) per probe, making the `filterNot` O(N^2); on large generated/benchmark
  // methods (tens of thousands of CFG nodes) this single line dominated runtime and could spin a
  // worker thread for many minutes. A hash-set lookup makes it O(N) overall.
  private val reachableNodeIds: Set[Long] = allNodesReversePostOrder.iterator.map(_.id).toSet
  private val allNodesEvenUnreachable =
      allNodesReversePostOrder ++ method.cfgNode.l.filterNot(x =>
          reachableNodeIds.contains(x.id)
      )
  val nodeToNumber: Map[StoredNode, Int] =
      allNodesEvenUnreachable.zipWithIndex.map { case (x, i) => x -> i }.toMap
  val numberToNode: Map[Int, StoredNode] =
      allNodesEvenUnreachable.zipWithIndex.map { case (x, i) => i -> x }.toMap

  val allNodesPostOrder: List[StoredNode] = allNodesReversePostOrder.reverse

  private val _succ: Map[StoredNode, List[StoredNode]] = initSucc(allNodesReversePostOrder)
  private val _pred: Map[StoredNode, List[StoredNode]] =
      initPred(allNodesReversePostOrder, method)

  override def succ(node: StoredNode): IterableOnce[StoredNode] =
      _succ.apply(node)

  override def pred(node: StoredNode): IterableOnce[StoredNode] =
      _pred.apply(node)

  /** Create a map that allows CFG successors to be retrieved for each node
    */
  private def initSucc(ns: List[StoredNode]): Map[StoredNode, List[StoredNode]] =
      ns.map {
          case n: Method   => n   -> firstParamOrBody(n)
          case ret: Return => ret -> List(firstOutputParam.getOrElse(exitNode))
          case param: MethodParameterIn =>
              param -> nextParamOrBody(param)
          case paramOut: MethodParameterOut => paramOut -> nextParamOutOrExit(paramOut)
          case cfgNode: CfgNode             => cfgNode  -> cfgNextOrFirstOutParam(cfgNode)
          case n =>
              n -> List()
      }.toMap

  /** Create a map that allows CFG predecessors to be retrieved for each node
    */
  private def initPred(ns: List[StoredNode], method: Method): Map[StoredNode, List[StoredNode]] =
      ns.map {
          case param: MethodParameterIn => param -> previousParamOrEntry(param)
          case paramOut: MethodParameterOut =>
              paramOut -> previousOutputParamOrLastNodeOfBody(paramOut)
          // the first node of the body follows itself when the body starts with a loop
          case n: CfgNode if method.cfgFirst.headOption.contains(n) =>
              n -> (lastParam.getOrElse(method) :: loopsBackTo(n))
          case n if n == exitNode     => n -> lastOutputParamOrLastNodeOfBody()
          case n @ (cfgNode: CfgNode) => n -> cfgNode.cfgPrev.l
          case n =>
              n -> List()
      }.toMap

  /** The nodes of a PHP or Ruby method from which a loop goes back to the first node of its body:
    * `foreach ($a as $k => $v) { $this->$k = $v; }` may be all there is to a method.
    */
  private def loopsBackTo(first: CfgNode): List[StoredNode] =
      if isPhp || isRuby then first.cfgPrev.filterNot(_ == method).l else Nil

  private def firstParamOrBody(n: Method): List[StoredNode] =
      if firstParam.isDefined then
        firstParam.toList
      else
        cfgNext(n)

  private def cfgNext(n: CfgNode): List[StoredNode] =
      try
        if n != null then
          n.out(EdgeTypes.CFG).map(_.asInstanceOf[StoredNode]).l
        else
          List.empty
      catch
        case _: NullPointerException =>
            List.empty
        case _: Exception =>
            List.empty

  private def nextParamOrBody(param: MethodParameterIn): List[StoredNode] =
    val nextParam = param.method.parameter.index(param.index + 1).headOption
    if nextParam.isDefined then nextParam.toList
    else param.method.cfgFirst.l

  private def nextParamOutOrExit(paramOut: MethodParameterOut): List[StoredNode] =
    val nextParam = paramOut.method.parameter.index(paramOut.index + 1).asOutput.headOption
    if nextParam.isDefined then nextParam.toList
    else List(exitNode)

  private def cfgNextOrFirstOutParam(cfgNode: CfgNode): List[StoredNode] =
    // `.cfgNext` would be wrong here because it filters `METHOD_RETURN`
    val successors =
        try
          if cfgNode != null then
            cfgNode.out(EdgeTypes.CFG).map(_.asInstanceOf[StoredNode]).l
          else
            List.empty
        catch
          case _: Exception => List.empty
    if successors == List(exitNode) && firstOutputParam.isDefined then
      List(firstOutputParam.get)
    else if (isPhp || isRuby) && firstOutputParam.isDefined then
      successors.map(next => if next == exitNode then firstOutputParam.get else next)
    else
      successors

  private def previousParamOrEntry(param: MethodParameterIn): List[StoredNode] =
    val prevParam = param.method.parameter.index(param.index - 1).headOption
    if prevParam.isDefined then prevParam.toList
    else List(method)

  private def previousOutputParamOrLastNodeOfBody(paramOut: MethodParameterOut): List[StoredNode] =
    val prevParam = paramOut.method.parameter.index(paramOut.index - 1).asOutput.headOption
    if prevParam.isDefined then prevParam.toList
    else lastActualCfgNodes

  private def lastOutputParamOrLastNodeOfBody(): List[StoredNode] =
      if lastOutputParam.isDefined then lastOutputParam.toList
      else lastActualCfgNodes
end ReachingDefFlowGraph

/** For each node of the graph, this transfer function defines how it affects the propagation of
  * definitions.
  */
class ReachingDefTransferFunction(flowGraph: ReachingDefFlowGraph)
    extends TransferFunction[StoredNode, mutable.BitSet]:

  private val nodeToNumber = flowGraph.nodeToNumber

  val method: Method = flowGraph.method

  private val isPhp = ArgumentBinding.isPhp(method)

  val gen: Map[StoredNode, mutable.BitSet] =
      initGen(method).withDefaultValue(mutable.BitSet())

  val kill: Map[StoredNode, mutable.BitSet] =
      initKill(method, gen).withDefaultValue(mutable.BitSet())

  /** For a given flow graph node `n` and set of definitions, apply the transfer function to obtain
    * the updated set of definitions, considering `gen(n)` and `kill(n)`.
    */
  override def apply(n: StoredNode, x: mutable.BitSet): mutable.BitSet =
      gen(n).union(x.diff(kill(n)))

  /** Initialize the map `gen`, a map that contains generated definitions for each flow graph node.
    */
  def initGen(method: Method): Map[StoredNode, mutable.BitSet] =

    val defsForParams =
        try
          method.parameter.l.map { param =>
              if param != null then
                param -> mutable.BitSet(Definition.fromNode(
                  param.asInstanceOf[StoredNode],
                  nodeToNumber
                ))
              else
                param -> mutable.BitSet()
          }
        catch
          case _: Exception => List.empty[(MethodParameterIn, mutable.BitSet)]

    // We filter out field accesses to ensure that they propagate
    // taint unharmed.

    // the definitions that the arguments a call does not change would have been
    val leftOut = mutable.BitSet()

    val defsForCalls =
        try
          method.call
              .filterNot { x =>
                  try
                    x == null || isFieldAccess(x.name)
                  catch
                    case _: Exception => true
              }
              .l
              .map { call =>
                  try
                    call -> {
                        val retVal = List(call).filter(_ != null)
                        // a template's interpolation of a value, or the props object a component
                        // element passes, reads its arguments and writes none of them
                        val arguments =
                            if ReachingDefGen.ReadOnlyTemplateOperators.contains(call.name) then Nil
                            else
                              call.argument
                                  .filter(hasValidGenType)
                                  .l
                                  .filter(_ != null)
                                  // a plain JavaScript call's `this` receiver is no variable of
                                  // the caller's that the call could change
                                  .filterNot(
                                    io.appthreat.dataflowengineoss.queryengine.ImplicitReceiver.matches
                                  )
                        val (unchanged, args) = arguments.partition(isUnchangedByCall)
                        leftOut |= definitionsOf(unchanged)
                        definitionsOf(retVal ++ args)
                    }
                  catch
                    case _: Exception => call -> mutable.BitSet()
              }
        catch
          case _: Exception => List.empty[(Call, mutable.BitSet)]

    // The limit on a method's definitions adds up the sets of `gen`, here and in the passes of the
    // tools built on this library. What is left out is counted under the graph's metadata node, which
    // is no node of the flow graph, so that the limit skips the same methods whatever a call changes.
    val counted = Cpg(method.graph).metaData.headOption.filter(_ => leftOut.nonEmpty)
        .map(_ -> leftOut)

    (defsForParams ++ defsForCalls ++ counted).toMap
  end initGen

  private def definitionsOf(nodes: Iterable[Expression]): mutable.BitSet =
      mutable.BitSet(nodes.collect {
          case x if nodeToNumber.contains(x) =>
              Definition.fromNode(x.asInstanceOf[StoredNode], nodeToNumber)
      }.toSeq*)

  /** How often each expression is called in the method, by its code. */
  private lazy val callsByCode: Map[String, Int] =
      method.call.l.groupMapReduce(_.code)(_ => 1)(_ + _)

  /** What a call is given and does not change:
    *
    *   - the result of another call written as its argument (`catchError(...)` in `pipe(map(...),
    *     catchError(...))`), unless the method writes the same expression again. `strcpy(buf(),
    *     src)` changes what a later `buf()` gives, while nothing can see a change to a result that
    *     is written once.
    *   - the package it is a function of (`path` in `path.resolve(name)`), see [[PackageImports]].
    *   - the class of a static call in Java, see [[StaticReceivers]].
    *
    * Any other object a call is made on may be changed by it, such as one of the project's own
    * (`store.put(value)`).
    */
  private def isUnchangedByCall(argument: Expression): Boolean =
      isRuby && RubyDefUse.isUnchangedByCall(argument) ||
          staticReceivers.isUnchangedByCall(argument) || (argument match
            case c: Call =>
                (c.argumentIndex > 0 || c.argumentName.isDefined) &&
                !c.name.startsWith("<operator>") && callsByCode.getOrElse(c.code, 0) <= 1
            case i: Identifier => PackageImports.isUnchangedByCall(i)
            case _             => false
          )

  private lazy val isRuby = ArgumentBinding.isRuby(method)

  private def textOf(call: Call): String =
      if isRuby then RubyDefUse.textOf(call) else call.code

  /** The reads and writes of elements and attributes in a Ruby method, by the object around them.
    */
  private lazy val partsByObject: Map[String, List[Call]] =
      if !isRuby then Map.empty
      else
        method.call.filter(c => isFieldAccess(c.name) || c.name == Operators.indexAccess).l
            .flatMap(c => RubyDefUse.objectsAround(c).map(o => RubyDefUse.textOf(o) -> c))
            .groupMap(_._1)(_._2)

  /** What an assignment to a Ruby variable replaces along with it: `list[0]` in `list = []`. */
  private def partsOf(assigned: Expression): Iterator[Call] =
      if isRuby && RubyDefUse.isAssigned(assigned) then
        partsByObject.getOrElse(RubyDefUse.textOf(assigned), Nil).iterator
      else Iterator.empty

  /** `list.clear`, which the frontend writes as an access, leaves nothing in the list. */
  private def killsOfClear(
    allIdentifiers: Map[String, List[CfgNode]]
  ): List[(StoredNode, mutable.BitSet)] =
      if !isRuby then Nil
      else
        method.call.filter(RubyDefUse.emptiesReceiver).l.flatMap { cleared =>
            cleared.argumentOption(1).collect { case i: Identifier =>
                val old =
                    allIdentifiers.getOrElse(i.name, Nil) ++ partsByObject.getOrElse(i.name, Nil)
                cleared -> mutable.BitSet(old.collect {
                    case x if nodeToNumber.contains(x) => Definition.fromNode(x, nodeToNumber)
                }*)
            }
        }

  private lazy val staticReceivers = StaticReceivers(method)

  /** PHP's `$$name`, which php2atom writes as the identifier `name` with the code `$$name`: it is
    * another variable than `$name`, so neither replaces the other's value.
    */
  private def isVariableVariable(identifier: Identifier): Boolean =
      identifier.code != null && identifier.code.startsWith("$$")

  /** Restricts the types of nodes that represent definitions.
    */
  private def hasValidGenType(node: Expression): Boolean =
      node != null && (node match
        case _: Call       => true
        case _: Identifier => true
        case _             => false
      )

  /** Initialize the map `kill`, a map that contains killed definitions for each flow graph node.
    *
    * All operations in our graph are represented by calls and non-operations such as identifiers or
    * field-identifiers have empty gen and kill sets, meaning that they just pass on definitions
    * unaltered.
    */
  private def initKill(
    method: Method,
    gen: Map[StoredNode, mutable.BitSet]
  ): Map[StoredNode, mutable.BitSet] =

    val allIdentifiers: Map[String, List[CfgNode]] =
      val results = mutable.Map.empty[String, List[CfgNode]]
      try
        method.ast
            .collect {
                case identifier: Identifier
                    if identifier != null && identifier.name != null &&
                        !isVariableVariable(identifier) =>
                    (identifier.name, identifier)
                case methodParameterIn: MethodParameterIn
                    if methodParameterIn != null && methodParameterIn.name != null =>
                    (methodParameterIn.name, methodParameterIn)
            }
            .foreach { case (name, node) =>
                try
                  val oldValues = results.getOrElse(name, Nil)
                  results.put(name, node :: oldValues)
                catch
                  case _: Exception =>
                      // Skip if there's an issue with this node
                      ()
            }
      catch
        case _: Exception =>
            // If AST traversal fails completely, return empty map
            ()
      end try
      results.toMap
    end allIdentifiers

    val allCalls: Map[String, List[Call]] =
        try
          method.call.l
              .filter { call =>
                  call != null && call.code != null
              }
              .groupBy(textOf)
              .withDefaultValue(List.empty[Call])
        catch
          case _: Exception => Map.empty[String, List[Call]].withDefaultValue(List.empty[Call])

    // Field-access calls keyed by the identifier they dereference, computed once per method.
    // killsForGens needs, for every identifier definition, the field accesses on that same
    // identifier; doing that as written - scanning every call and walking its AST children per
    // identifier definition - is O(identifiers x calls) work for a fact that is a property of
    // the call, not of the identifier. The index makes the per-identifier cost one lookup.
    // Same predicate as the scan it replaces: name == fieldAccess with an identifier ANYWHERE in
    // the call's AST subtree carrying that name (`call.ast` is transitive, which is what the
    // `nameExact` scan asked too). allCalls only contains calls with non-null code, so calls
    // whose code is null stay excluded exactly as before. The per-call name set is deduplicated
    // because the scan yielded each matching call once - `a.b if a else a.c` would otherwise
    // enter the list for `a` more than once.
    val fieldAccessesByBase: Map[String, List[Call]] =
        try
          val results = mutable.LinkedHashMap.empty[String, List[Call]]
          allCalls.valuesIterator.flatten.foreach { call =>
              try
                if call != null && call.name == Operators.fieldAccess && call.ast != null then
                  val identifiers = call.ast.isIdentifier
                  if identifiers != null then
                    // a new `$k` does not take away what was written to `$this->$k`
                    val written = if isPhp then PhpDefUse.pathOf(call).map(_.variable) else None
                    written.fold(identifiers.name.toSet)(Set(_)).foreach { name =>
                        results.put(name, call :: results.getOrElse(name, Nil))
                    }
              catch
                case _: Exception => ()
          }
          results.toMap.withDefaultValue(Nil)
        catch
          case _: Exception => Map.empty[String, List[Call]].withDefaultValue(Nil)
    end fieldAccessesByBase

    // We filter out field accesses to ensure that they propagate
    // taint unharmed.

    val kills = method.call
        .filterNot { call =>
            try
              call == null || isGenericMemberAccessName(call.name)
            catch
              case _: Exception => true
        }
        .map { call =>
            try
              call -> killsForGens(gen(call), allIdentifiers, allCalls, fieldAccessesByBase)
            catch
              case _: Exception =>
                  // If we can't process this call, return empty kill set
                  call -> mutable.BitSet()
        }
    (kills ++ killsOfClear(allIdentifiers)).toMap
  end initKill

  /** The only way in which a call can kill another definition is by generating a new definition for
    * the same variable. Given the set of generated definitions `gens`, we calculate definitions of
    * the same variable for each, that is, we calculate kill(call) based on gen(call).
    */
  private def killsForGens(
    genOfCall: mutable.BitSet,
    allIdentifiers: Map[String, List[CfgNode]],
    allCalls: Map[String, List[Call]],
    fieldAccessesByBase: Map[String, List[Call]]
  ): mutable.BitSet =

    def definitionsOfSameVariable(definition: Definition): Iterator[Definition] =
      val definedNodes = flowGraph.numberToNode(definition) match
        case param: MethodParameterIn =>
            allIdentifiers(param.name).iterator
                .filter(x => x.id != param.id)
        case identifier: Identifier if isVariableVariable(identifier) => Iterator.empty
        case identifier: Identifier =>
            val sameIdentifiers = allIdentifiers(identifier.name).iterator
                .filter(x => x.id != identifier.id)

            /** Killing an identifier should also kill field accesses on that identifier. For
              * example, a reassignment `x = new Box()` should kill any previous calls to `x.value`,
              * `x.length()`, etc. Indexed once per method in `initKill` - the scan it replaces
              * visited every call and walked its AST children per identifier definition.
              */
            val sameObjects: Iterator[Call] =
                try
                  fieldAccessesByBase(identifier.name).iterator
                catch
                  case _: Exception => Iterator.empty

            sameIdentifiers ++ sameObjects ++ partsOf(identifier)
        case call: Call =>
            // `self.name` in Ruby can be the attribute that is assigned and a call that reads it
            // and `list[i]` is another element once `i` has changed
            (if isRuby && RubyDefUse.hasComputedKey(call) then Iterator.empty
             else
               allCalls(textOf(call)).iterator
                   .filter(x => x.id != call.id && (!isRuby || x.name == call.name))
            ) ++ partsOf(call)
        case _ => Iterator.empty
      definedNodes
          // It can happen that the CFG is broken and contains isolated nodes,
          // in which case they are not in `nodeToNumber`. Let's filter those.
          .collect {
              case x if nodeToNumber.contains(x) => Definition.fromNode(x, nodeToNumber)
          }
    end definitionsOfSameVariable

    val res = mutable.BitSet()
    for definition <- genOfCall do
      try
        res.addAll(definitionsOfSameVariable(definition))
      catch
        case _: Exception =>
            // Skip this definition if it causes issues due to corrupted CPG
            ()
    res
  end killsForGens
end ReachingDefTransferFunction

/** Lone Identifier Optimization: we first determine and store all identifiers that neither refer to
  * a local nor a parameter and that appear only once as a call argument and not also in a return
  * statement. For these identifiers, we know that they are not used in any other location in the
  * code, and so, we remove them from `gen` sets so that they need not be propagated through the
  * entire graph only to determine that they reach the exit node. Instead, when creating reaching
  * definition edges, we simply create edges from the identifier to the exit node.
  */
class OptimizedReachingDefTransferFunction(flowGraph: ReachingDefFlowGraph)
    extends ReachingDefTransferFunction(flowGraph):

  lazy val loneIdentifiers: Map[Call, List[Definition]] =
    val identifiersInReturns =
        try
          method._returnViaContainsOut.ast.isIdentifier.name.l
        catch
          case _: Exception => List.empty[String]
    val paramAndLocalNames =
        try
          method.parameter.name.l ++ method.local.name.l
        catch
          case _: Exception => List.empty[String]
    val callArgPairs =
        try
          method.call.flatMap { call =>
              try
                call.argument.isIdentifier
                    .filterNot(i => paramAndLocalNames.contains(i.name))
                    .filterNot(i => identifiersInReturns.contains(i.name))
                    // a global is declared elsewhere and read by other methods: its definitions
                    // here must reach them (`GlobalVariableDefUsePass`)
                    .filterNot(i => i._refOut.exists(_.isInstanceOf[Local]))
                    .map(arg => (arg.name, call, arg))
              catch
                case _: Exception => List.empty[(String, Call, Identifier)]
          }.l
        catch
          case _: Exception => List.empty[(String, Call, Identifier)]

    callArgPairs
        .groupBy(_._1)
        .collect {
            case (_, v) if v.size == 1 => v.map { case (_, call, arg) => (call, arg) }.head
        }
        .toList
        .groupBy(_._1)
        .map { case (k, v) =>
            (
              k,
              v.filter(x => flowGraph.nodeToNumber.contains(x._2))
                  .map(x => Definition.fromNode(x._2, flowGraph.nodeToNumber))
            )
        }
  end loneIdentifiers

  override def initGen(method: Method): Map[StoredNode, mutable.BitSet] =
      withoutLoneIdentifiers(super.initGen(method))

  private def withoutLoneIdentifiers(g: Map[StoredNode, mutable.BitSet])
    : Map[StoredNode, mutable.BitSet] =
      g.map { case (k, defs) =>
          k match
            case call: Call if loneIdentifiers.contains(call) =>
                (call, defs.filterNot(loneIdentifiers(call).contains(_)))
            // what is only counted loses the lone identifiers as the calls do
            case metaData: MetaData =>
                (metaData, defs.diff(loneIdentifiers.values.flatten.to(mutable.BitSet)))
            case _ => (k, defs)
      }
end OptimizedReachingDefTransferFunction

class ReachingDefInit(gen: Map[StoredNode, mutable.BitSet])
    extends InOutInit[StoredNode, mutable.BitSet]:
  override def initIn: Map[StoredNode, mutable.BitSet] =
      Map
          .empty[StoredNode, mutable.BitSet]
          .withDefaultValue(mutable.BitSet())

  override def initOut: Map[StoredNode, mutable.BitSet] = gen

object ReachingDefGen:
  /** The template operators jssrc2cpg emits (`<operator>.interpolation`, `<operator>.jsxProps`) and
    * string templates (`` `${a}/${b}` ``, f-strings): they only read their arguments. Counting
    * those as redefined made a template's read of one field (`{{ data.q }}`) a definition that
    * reached every later read off the same object, and a temporary file name that shares a shell
    * command with a request value (`` `convert ${image} ${out}` ``) tainted by it. In an object,
    * not a class field: generation runs while the transfer function is constructed.
    */
  val ReadOnlyTemplateOperators: Set[String] =
      Set("<operator>.interpolation", "<operator>.jsxProps", "<operator>.formatString")
