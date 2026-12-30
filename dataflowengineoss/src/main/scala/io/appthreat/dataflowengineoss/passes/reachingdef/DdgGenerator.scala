package io.appthreat.dataflowengineoss.passes.reachingdef

import io.appthreat.dataflowengineoss.semanticsloader.Semantics
import io.appthreat.dataflowengineoss.{
    GlobalScopeMethodNames,
    globalFromLiteral,
    identifiersFromCapturedScopes
}
import io.appthreat.dataflowengineoss.queryengine.AccessPathUsage.toTrackedBaseAndAccessPathSimple
import io.appthreat.dataflowengineoss.queryengine.ImplicitReceiver
import io.appthreat.x2cpg.Defines
import io.shiftleft.codepropertygraph.generated.EvaluationStrategies
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{DispatchTypes, EdgeTypes, Operators, PropertyNames}
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.accesspath.MatchResult
import io.shiftleft.semanticcpg.language.operatorextension.allAssignmentTypes
import overflowdb.BatchedUpdate.DiffGraphBuilder

import scala.collection.{Set, mutable}

/** Creation of data dependence edges based on solution of the ReachingDefProblem.
  */
class DdgGenerator(
  semantics: Semantics,
  sharedCache: DdgSharedCache = new DdgSharedCache(sharedAcrossMethods = false)
):

  implicit val s: Semantics = semantics

  /** Once reaching definitions have been computed, we create a data dependence graph by checking
    * which reaching definitions are relevant, meaning that a symbol is propagated that is used by
    * the target node.
    *
    * @param dstGraph
    *   the diff graph to add edges to
    * @param problem
    *   the reaching definition problem
    * @param solution
    *   the solution to `problem`
    */
  def addReachingDefEdges(
    dstGraph: DiffGraphBuilder,
    method: Method,
    problem: DataFlowProblem[StoredNode, mutable.BitSet],
    solution: Solution[StoredNode, mutable.BitSet]
  ): Unit =
    implicit val implicitDst: DiffGraphBuilder = dstGraph

    val numberToNode = problem.flowGraph.asInstanceOf[ReachingDefFlowGraph].numberToNode
    val in           = solution.in
    val gen = solution.problem.transferFunction.asInstanceOf[ReachingDefTransferFunction].gen

    val allNodes = in.keys.toList
    // three refinements of the def-use edges are for JavaScript only: the whole base chain of a
    // member read, the callee of a call, and closure captures
    val javaScript = sharedCache.isJavaScript(method)
    // PHP writes and reads variables and elements whose names it computes
    val isPhp = sharedCache.isPhp(method)
    val php = Option.when(isPhp)(new PhpDefUse(method, in, numberToNode))
        .filterNot(_.isTrivial)
    val usageAnalyzer =
        new UsageAnalyzer(problem, in, matchBaseChain = javaScript, php = php)

    /** Add an edge from the entry node to each node that does not have other incoming definitions.
      */
    def addEdgesFromEntryNode(): Unit =
        // Add edges from the entry node
        allNodes
            .filter(n => isDdgNode(n) && usageAnalyzer.usedIncomingDefs(n).isEmpty)
            .foreach { node =>
                addEdge(method, node)
            }

    // This handles `foo(new Bar()) or return new Bar()`
    def addEdgeForBlock(block: Block, towards: StoredNode): Unit =
        block.astChildren.lastOption match
          case None => // Do nothing
          case Some(node: Identifier) =>
              val edgesToAdd = in(node).toList
                  .flatMap(numberToNode.get)
                  .filter(inDef => usageAnalyzer.isUsing(node, inDef))
                  .collect {
                      case identifier: Identifier => identifier
                      case call: Call             => call
                  }
              edgesToAdd.foreach { inNode =>
                  addEdge(inNode, block, nodeToEdgeLabel(inNode))
              }
              if edgesToAdd.nonEmpty then
                addEdge(block, towards)
          case Some(node: Call) =>
              addEdge(node, block, nodeToEdgeLabel(node))
              addEdge(block, towards)
          case _ => // Do nothing
    def addDefinition(definition: StoredNode, use: StoredNode): Unit =
      val seen = if isPhp then PhpDefUse.elementSeen(definition, use) else Some(definition)
      seen.filter(_ != use).foreach(d => addEdge(d, use, nodeToEdgeLabel(d)))

    def addEdgesFromUncertainWrites(names: PhpDefUse, node: StoredNode): Unit =
        usageAnalyzer.usedIncomingDefs(node).foreach { (use, ins) =>
          val known = ins.map(numberToNode)
          names.reaching(node, use).distinct.filterNot(known.contains).foreach { write =>
              addEdge(write, use, nodeToEdgeLabel(write))
          }
        }

    /** Adds incoming edges to arguments of call sites, including edges between arguments of the
      * same call site.
      */
    def addEdgesToCallSite(call: Call): Unit =
      // Edges between arguments of call sites
      usageAnalyzer.usedIncomingDefs(call).foreach { case (use, ins) =>
          ins.foreach { in =>
            val inNode = numberToNode(in)
            if inNode != use then
              addDefinition(inNode, use)
          }
      }
      php.foreach { names =>
        addEdgesFromUncertainWrites(names, call)
        names.variablesRead(call).foreach(v => addEdge(v, call, nodeToEdgeLabel(v)))
      }

      // For all calls, assume that input arguments
      // taint corresponding output arguments
      // and the return value. We filter invalid
      // edges at query time (according to the given semantic).
      usageAnalyzer.uses(call).foreach { use =>
          gen(call).foreach { g =>
            val genNode = numberToNode(g)
            if use != genNode && isDdgNode(use) then
              addEdge(use, genNode, nodeToEdgeLabel(use))
          }
      }

      // The callee of `command()` gives the call its value and is not linked to the arguments.
      if javaScript then
        call.receiver.collect { case callee: Identifier => callee }.foreach { callee =>
          usageAnalyzer.definitionsUsed(callee, call).foreach { definition =>
              addEdge(definition, callee, nodeToEdgeLabel(definition))
          }
          addEdge(callee, call, nodeToEdgeLabel(callee))
        }

      // An access to a part of a value (`v["k"]`, `v.f`, `*v`) defines nothing, so that taint
      // passes through it unharmed, and it is reached by the definitions that name the variable
      // it reads. A value that is computed has no such name: a call's result
      // (`explode(",", $s)[1]`, `f().k`), another access (`$a["b"]["c"]`, `route.query.next`),
      // a coalesce, a conditional or a cast. The access takes its value from that expression.
      if usageAnalyzer.isContainerAccess(call) then
        call.argument.headOption.foreach {
            case operand: Call => addEdge(operand, call, nodeToEdgeLabel(operand))
            case _             =>
        }

      // This handles `foo(new Bar())`, which is lowered to
      // `foo({Bar tmp = Bar.alloc(); tmp.init(); tmp})`. A macro invocation's value is its
      // expansion's, the block it holds: `CMD` for `#define CMD data` is `data`.
      val blocks = call.argument.isBlock.l ++
          (if call.dispatchType == DispatchTypes.INLINED then call.astChildren.isBlock.l else Nil)
      blocks.distinct.foreach { block => addEdgeForBlock(block, call) }
    end addEdgesToCallSite

    def addEdgesToReturn(ret: Return): Unit =
      // This handles `return new Bar()`, which is lowered to
      // `return {Bar tmp = Bar.alloc(); tmp.init(); tmp}`
      usageAnalyzer.uses(ret).collectAll[Block].foreach(block => addEdgeForBlock(block, ret))
      usageAnalyzer.usedIncomingDefs(ret).foreach {
          case (use: CfgNode, inElements) =>
              addEdge(use, ret, use.code)
              inElements
                  .filterNot(x => numberToNode.get(x).contains(use))
                  .flatMap(numberToNode.get)
                  .foreach { inElemNode =>
                      addDefinition(inElemNode, use)
                  }
              if inElements.isEmpty then
                addEdge(method, ret)
          case (_, _) =>
      }
      php.foreach(addEdgesFromUncertainWrites(_, ret))
      addEdge(ret, method.methodReturn, "<RET>")

    /** A generator hands the key and the value of each `yield` to the code that iterates over it,
      * as a function hands on what it returns.
      */
    def addEdgesToYield(yielded: ControlStructure): Unit =
      usageAnalyzer.uses(yielded).collectAll[Block].foreach(addEdgeForBlock(_, yielded))
      usageAnalyzer.usedIncomingDefs(yielded).foreach { (use, inElements) =>
        addEdge(use, yielded, nodeToEdgeLabel(use))
        inElements.flatMap(numberToNode.get).filter(_ != use).foreach { inNode =>
            addDefinition(inNode, use)
        }
      }
      php.foreach(addEdgesFromUncertainWrites(_, yielded))
      addEdge(yielded, method.methodReturn, "<RET>")

    def addEdgesToMethodParameterOut(paramOut: MethodParameterOut): Unit =
      // There is always an edge from the method input parameter
      // to the corresponding method output parameter as modifications
      // of the input parameter only affect a copy.
      paramOut.paramIn.foreach { paramIn =>
          addEdge(paramIn, paramOut, paramIn.name)
      }
      usageAnalyzer.usedIncomingDefs(paramOut).foreach { case (_, inElements) =>
          inElements.foreach { inElement =>
            val inElemNode = numberToNode(inElement)
            val edgeLabel  = nodeToEdgeLabel(inElemNode)
            addEdge(inElemNode, paramOut, edgeLabel)
          }
      }

    /** PHP passes by value unless the parameter is written `&$p`. The caller then sees no new value
      * of the parameter, nor of an element of it when it holds an array, only the properties set on
      * an object. A parameter by reference has the last value assigned to it.
      */
    def addEdgesToPhpParameterOut(paramOut: MethodParameterOut): Unit =
      val paramIn     = paramOut.paramIn.l
      val byReference = paramIn.exists(_.evaluationStrategy == EvaluationStrategies.BY_REFERENCE)
      paramIn.foreach { p =>
          if !byReference || problem.flowGraph.asInstanceOf[ReachingDefFlowGraph].nodeToNumber
                .get(p).exists(in(paramOut).contains)
          then addEdge(p, paramOut, p.name)
      }
      val uncertain =
          php.toList.flatMap(names => names.reaching(paramOut, paramOut)).filterNot(d =>
              !byReference && d.isInstanceOf[Call] && !PhpDefUse.isPropertyWrite(d)
          )
      (usageAnalyzer.usedIncomingDefs(paramOut).values.flatten.map(numberToNode) ++ uncertain)
          .toList.distinct
          .filter(d => byReference || !PhpDefUse.staysInCallee(d, paramIn))
          .foreach(d => addEdge(d, paramOut, nodeToEdgeLabel(d)))

    /** The operand of a `throw` and the results of a `match` are no arguments, so nothing else
      * links them to their definitions, or a result to what takes the value of the `match`.
      */
    def addEdgesToStatementValues(): Unit =
        method._controlStructureViaContainsOut.foreach { statement =>
            PhpDefUse.valuesOf(statement).foreach { value =>
              value match
                case block: Block =>
                    block.astChildren.lastOption.collect { case i: Identifier => i }.foreach { i =>
                        addDefinitionsOf(i, block)
                    }
                case i: Identifier => addDefinitionsOf(i, i)
                case _             =>
              PhpDefUse.takerOf(statement).foreach(addEdge(value, _, nodeToEdgeLabel(value)))
            }
        }

    def addDefinitionsOf(use: Identifier, target: StoredNode): Unit =
        in(use).toList.flatMap(numberToNode.get)
            .filter(d => d != use && usageAnalyzer.isUsing(use, d))
            .foreach(d => addEdge(d, target, nodeToEdgeLabel(d)))

    def addEdgesToExitNode(exitNode: MethodReturn): Unit =
        in(exitNode).foreach { i =>
          val iNode = numberToNode(i)
          addEdge(iNode, exitNode, nodeToEdgeLabel(iNode))
        }

    /** This is part of the Lone-identifier optimization: as we remove lone identifiers from `gen`
      * sets, we must now retrieve them and create an edge from each lone identifier to the exit
      * node.
      */
    def addEdgesFromLoneIdentifiersToExit(method: Method): Unit =
      val numberToNode = problem.flowGraph.asInstanceOf[ReachingDefFlowGraph].numberToNode
      val exitNode     = method.methodReturn
      val transferFunction =
          solution.problem.transferFunction.asInstanceOf[OptimizedReachingDefTransferFunction]
      val genOnce = transferFunction.loneIdentifiers
      genOnce.foreach { case (_, defs) =>
          defs.foreach { d =>
            val dNode = numberToNode(d)
            addEdge(dNode, exitNode, nodeToEdgeLabel(dNode))
          }
      }

    /** The field access that reads from `base`, such as `options.file` for `options`. */
    def accessOn(base: Identifier): Option[Call] =
        base.astIn.nextOption().collect {
            case access: Call
                if usageAnalyzer.isContainerAccess(access) &&
                    access.argument.headOption.contains(base) =>
                access
        }

    /** The `this` of an arrow function is a parameter of its own in the graph and not a captured
      * variable. What the arrow function reads off `this` is linked here to what the field may hold
      * where the arrow function is written.
      */
    def addEdgesToReadsOfThisInArrowFunctions(): Unit =
      def isOffThis(node: StoredNode): Boolean =
          node match
            case access: Call if usageAnalyzer.isContainerAccess(access) =>
                access.argument.headOption.exists {
                    case base: Identifier => base.name == "this"
                    case base             => isOffThis(base)
                }
            case _ => false
      // The value as an expression on `this`: `this.a.b` itself, and `this.a` for the temporary
      // that `const { a } = this` reads `a` from.
      def pathFromThis(node: Expression, passed: Set[String] = Set.empty): Option[String] =
          node match
            case base: Identifier if base.name == "this" => Some("this")
            case tmp: Identifier if tmp.name.startsWith("_tmp_") && !passed.contains(tmp.name) =>
                tmp.refsTo.collectAll[Local].referencingIdentifiers.argumentIndex(1)
                    .flatMap(_._argumentIn).collect {
                        case set: Call if set.name == Operators.assignment => set.argument(2)
                    }.nextOption().flatMap(pathFromThis(_, passed + tmp.name))
            case access: Call if usageAnalyzer.isContainerAccess(access) =>
                access.argument.headOption.flatMap { base =>
                    pathFromThis(base, passed).map(_ + access.code.stripPrefix(base.code))
                }
            case _ => None
      def isWritten(access: Call): Boolean =
          access.argumentIndex == 1 && access.inCall.exists(_.name == Operators.assignment)
      val reaching = mutable.HashMap.empty[StoredNode, List[Call]]
      def accessesReaching(node: StoredNode): List[Call] =
          reaching.getOrElseUpdate(
            node,
            in.get(node).toList.flatten.map(numberToNode).collect {
                case access: Call if isOffThis(access) => access
            }
          )
      // A call without arguments, such as `this.items.asReadonly()`, puts nothing into the field.
      def definitionsAt(
        node: StoredNode,
        holds: Call => Boolean,
        passed: Set[StoredNode]
      ): List[Call] =
          accessesReaching(node).filter(holds).flatMap { access =>
              access.inCall.nextOption() match
                case Some(call) if call.argument.size == 1 && !passed.contains(call) =>
                    definitionsAt(call, holds, passed + call)
                case _ => List(access)
          }.distinct
      def arrowFunctionsIn(outer: Method): Iterator[MethodRef] =
          outer._methodRefViaContainsOut.filter(ref => isArrowFunction(ref.referencedMethod))
      // A reference inside an arrow function can name that function again, or one around it, so
      // each is visited once.
      def withThoseInside(arrow: Method): List[Method] =
        val found   = mutable.LinkedHashMap(arrow.id() -> arrow)
        val pending = mutable.Queue(arrow)
        while pending.nonEmpty do
          arrowFunctionsIn(pending.dequeue()).map(_.referencedMethod).foreach { inner =>
              if !found.contains(inner.id()) then
                found.put(inner.id(), inner)
                pending.enqueue(inner)
          }
        found.values.toList
      def readsOffThis(arrow: Method): List[(String, Call)] =
          sharedCache.readsOffThis(arrow)(
            arrow._callViaContainsOut.filter(c =>
                usageAnalyzer.isContainerAccess(c) && !isWritten(c)
            ).flatMap(access => pathFromThis(access).map(_ -> access)).toList
          )
      if numberToNode.values.exists(isOffThis) then
        arrowFunctionsIn(method).foreach { ref =>
            withThoseInside(ref.referencedMethod).flatMap(readsOffThis)
                .groupMap(_._1)(_._2)
                .foreach { case (path, reads) =>
                    def holds(access: Call): Boolean =
                        reads.find(_.code == path) match
                          case Some(read) => usageAnalyzer.isUsing(read, access)
                          // only destructured reads, whose code does not name `this`
                          case None =>
                              path == access.code || path.startsWith(s"${access.code}.") ||
                              path.startsWith(s"${access.code}[")
                    definitionsAt(ref, holds, Set.empty).foreach { definition =>
                        reads.foreach { read =>
                          addEdge(definition, read, nodeToEdgeLabel(definition))
                          // `this.url()`, where the field holds a function or a signal
                          read._receiverIn.collect { case call: Call => call }
                              .foreach(addEdge(definition, _, nodeToEdgeLabel(definition)))
                        }
                    }
                }
        }
      end if
    end addEdgesToReadsOfThisInArrowFunctions

    /** An arrow function, which has the `this` of the function it is written in. */
    def isArrowFunction(function: Method): Boolean =
        function._modifierViaAstOut.exists(_.modifierType == "LAMBDA")

    def addEdgesToCapturedIdentifiersAndParameters(): Unit =
      def firstUsages(identifier: Identifier): List[Identifier] =
          sharedCache.firstUsages(identifier)
      def firstAndLastUsages(identifier: Identifier): List[(Identifier, Identifier)] =
          sharedCache.firstAndLastUsages(identifier)

      val identifierDestPairs =
          method._identifierViaContainsOut.flatMap { identifier =>
              firstAndLastUsages(identifier)
                  .flatMap { case (firstUsage, lastUsage) =>
                      (
                        identifier.lineNumber,
                        firstUsage.lineNumber,
                        lastUsage.lineNumber
                      ) match
                        case (Some(iNo), Some(fNo), _) if iNo <= fNo =>
                            Some(identifier, firstUsage)
                        case (Some(iNo), _, Some(lNo)) if iNo >= lNo =>
                            Some(lastUsage, identifier)
                        case _ => None
                  }
          }.distinct

      identifierDestPairs
          .foreach { case (src, dst) =>
              addEdge(src, dst, nodeToEdgeLabel(src))
          }
      // JavaScript and PHP: every read of a captured variable inside the closure sees the outer
      // value, not only the first one. Components define their handlers and effects as closures
      // over what they read at the top (`const next = params.get('next'); useEffect(() => {
      // if (next) location.href = next })`), and a use in the closure defines nothing for a later
      // use to be reached from, so an edge to the first read alone (the `if (next)` test) left the
      // read in the sink unconnected.
      if javaScript || isPhp then
        method._identifierViaContainsOut.foreach { identifier =>
            firstUsages(identifier).foreach { usage =>
                if usage.method != method &&
                  identifier.lineNumber.zip(usage.lineNumber).exists((i, u) =>
                      i.intValue <= u.intValue
                  )
                then
                  addEdge(identifier, usage, nodeToEdgeLabel(identifier))
                  if javaScript then
                    accessOn(usage).foreach(addEdge(identifier, _, nodeToEdgeLabel(identifier)))
                  // `$a["k"] = v` before the closure and `$a["k"]` in it
                  if isPhp then
                    PhpDefUse.sameElement(identifier, usage).foreach { (write, read) =>
                        addEdge(write, read, nodeToEdgeLabel(write))
                    }
            }
        }
      method.parameter.foreach { param =>
          identifiersFromCapturedScopes(param).foreach { identifier =>
            addEdge(param, identifier, nodeToEdgeLabel(param))
            accessOn(identifier).foreach(addEdge(param, _, nodeToEdgeLabel(param)))
          }
      }
      if javaScript then addEdgesToReadsOfThisInArrowFunctions()

      // `globalFromLiteral(lit)` is non-empty only when an assignment among the literal's AST
      // ancestors (up to the nearest METHOD) belongs to a global-scope method. The literals that can
      // qualify are therefore those in the AST of such an assignment, without crossing into a
      // nested METHOD - found by walking down from the few qualifying assignments, instead of
      // walking up from every literal of the file. Survivors are visited in the original AST order
      // and still go through `globalFromLiteral`, so the result is unchanged.
      val globalIdentifiers =
          if !sharedCache.hasGlobalScopeInAst(method) then Nil
          else
            val candidates = literalsUnderGlobalAssignments(method)
            if candidates.isEmpty then Nil
            else
              method.ast.isLiteral
                  .filter(lit => candidates.contains(lit.id()))
                  .flatMap(globalFromLiteral)
                  .collectAll[Identifier]
                  .l
      globalIdentifiers
          .foreach { global =>
              firstUsages(global).foreach { identifier =>
                  addEdge(global, identifier, nodeToEdgeLabel(global))
              }
          }
    end addEdgesToCapturedIdentifiersAndParameters

    addEdgesFromEntryNode()
    allNodes.foreach {
        case call: Call                            => addEdgesToCallSite(call)
        case ret: Return                           => addEdgesToReturn(ret)
        case GeneratorYield(yielded)               => addEdgesToYield(yielded)
        case paramOut: MethodParameterOut if isPhp => addEdgesToPhpParameterOut(paramOut)
        case paramOut: MethodParameterOut          => addEdgesToMethodParameterOut(paramOut)
        case _                                     =>
    }

    if isPhp then addEdgesToStatementValues()
    addEdgesToCapturedIdentifiersAndParameters()
    addEdgesToExitNode(method.methodReturn)
    addEdgesFromLoneIdentifiersToExit(method)
  end addReachingDefEdges

  /** Ids of the literals in the AST of an assignment, in `method`'s AST, that belongs to a
    * global-scope method - not descending into nested METHODs, where an upward walk from a literal
    * would stop before reaching the assignment.
    */
  private def literalsUnderGlobalAssignments(method: Method): Set[Long] =
    val out  = Set.newBuilder[Long]
    val work = mutable.Stack.empty[AstNode]
    method.ast.isCall
        .filter(c => allAssignmentTypes.contains(c.name))
        .filter(c => Option(c.method).exists(m => GlobalScopeMethodNames.contains(m.name)))
        .foreach(work.push)
    while work.nonEmpty do
      work.pop() match
        case _: Method    =>
        case lit: Literal => out += lit.id()
        case node         => node._astOut.foreach { case c: AstNode => work.push(c); case _ => }
    out.result()

  private def addEdge(fromNode: StoredNode, toNode: StoredNode, variable: String = "")(implicit
    dstGraph: DiffGraphBuilder
  ): Unit =
    if fromNode.isInstanceOf[Unknown] || toNode.isInstanceOf[Unknown] then
      return

    (fromNode, toNode) match
      case (parentNode: CfgNode, childNode: CfgNode)
          if EdgeValidator.isValidEdge(childNode, parentNode) =>
          dstGraph.addEdge(
            fromNode,
            toNode,
            EdgeTypes.REACHING_DEF,
            PropertyNames.VARIABLE,
            variable
          )
      case _ =>

  /** There are a few node types that (a) are not to be considered in the DDG, or (b) are not
    * standalone DDG nodes, or (c) have a special meaning in the DDG. This function indicates
    * whether the given node is just a regular DDG node instead.
    */
  private def isDdgNode(x: StoredNode): Boolean =
      x match
        case _: Method           => false
        case _: ControlStructure => false
        case _: FieldIdentifier  => false
        case _: JumpTarget       => false
        case _: MethodReturn     => false
        case _                   => true

  private def nodeToEdgeLabel(node: StoredNode): String =
      node match
        case n: MethodParameterIn => n.name
        case n: CfgNode           => n.code
        case _                    => ""
end DdgGenerator

/** Upon calculating reaching definitions, we find ourselves with a set of incoming definitions
  * `in(n)` for each node `n` of the flow graph. This component determines those of the incoming
  * definitions that are relevant as the value they define is actually used by `n`.
  */
private class UsageAnalyzer(
  problem: DataFlowProblem[StoredNode, mutable.BitSet],
  in: Map[StoredNode, Set[Definition]],
  matchBaseChain: Boolean = false,
  php: Option[PhpDefUse] = None
):

  val numberToNode: Map[Definition, StoredNode] =
      problem.flowGraph.asInstanceOf[ReachingDefFlowGraph].numberToNode

  // `*p` reaches the object `p` points to as `p[0]` does: a read of `*p` uses `p`'s definition,
  // and a write through `*p` reaches later uses of `p`
  private val containerSet =
      Set(
        Operators.fieldAccess,
        Operators.indexAccess,
        Operators.indirectIndexAccess,
        Operators.indirectFieldAccess,
        Operators.indirection
      )
  private val indirectionAccessSet = Set(Operators.addressOf, Operators.indirection)
  val usedIncomingDefs: Map[StoredNode, Map[StoredNode, Set[Definition]]] = initUsedIncomingDefs()

  /** Only `Call`, `Return`, `yield` and `MethodParameterOut` nodes ever have non-empty `uses` (see
    * [[uses]]), so only they can have non-empty used-incoming-defs. We therefore compute entries
    * for those nodes alone and default every other node to the empty map - identical to mapping
    * over all nodes (which produced empty maps for the rest) but without allocating an entry, and
    * without calling `uses`, for every identifier/literal/etc. in the method.
    */
  def initUsedIncomingDefs(): Map[StoredNode, Map[StoredNode, Set[Definition]]] =
      in.keys.iterator.collect {
          case node: Call               => node -> usedIncomingDefsForNode(node)
          case node: Return             => node -> usedIncomingDefsForNode(node)
          case node: MethodParameterOut => node -> usedIncomingDefsForNode(node)
          case GeneratorYield(node)     => node -> usedIncomingDefsForNode(node)
      }.toMap.withDefaultValue(Map.empty[StoredNode, Set[Definition]])

  /** The definitions of `use` that reach `node`. */
  def definitionsUsed(use: StoredNode, node: StoredNode): Set[StoredNode] =
      in(node).map(numberToNode).filter(isUsing(use, _))

  private def usedIncomingDefsForNode(node: StoredNode): Map[StoredNode, Set[Definition]] =
      uses(node).map { use =>
          use -> in(node).filter { inElement =>
            val inElemNode = numberToNode(inElement)
            isUsing(use, inElemNode)
          }
      }.toMap

  def isUsing(use: StoredNode, inElemNode: StoredNode): Boolean =
      !php.exists(_.confusesNames(use, inElemNode)) &&
          (sameVariable(use, inElemNode) || isContainer(use, inElemNode) ||
              isPart(use, inElemNode) || isAlias(use, inElemNode))

  /** Determine whether the node `use` describes a container for `inElement`, e.g., use = `ptr`
    * while inElement = `ptr->foo`, or use = `buf` while inElement = `buf + len`: a call that writes
    * through a pointer moved by pointer arithmetic (`strncat(buf + len, src, n)`) writes the object
    * the pointer operand points to.
    */
  private def isContainer(use: StoredNode, inElement: StoredNode): Boolean =
      inElement match
        case call: Call if containerSet.contains(call.name) =>
            call.argument.headOption.exists { base =>
                nodeToString(use) == nodeToString(base)
            }
        case call: Call =>
            pointerOperandOf(call).exists { base =>
              val written = nodeToString(base)
              nodeToString(use) == written || addressOrCastOf(use).exists(
                nodeToString(_) == written
              )
            }
        case _ => false

  /** The pointer a use passes on unchanged but for its address or type: `&buf` (a callee that is
    * given `&buf` reads the buffer through `*p`) or `(char *)buf`.
    */
  private def addressOrCastOf(use: StoredNode): Option[Expression] =
      use match
        case c: Call if c.name == Operators.addressOf => c.argument.l.headOption
        case c: Call if c.name == Operators.cast =>
            c.argument.l.lastOption.flatMap(inner => addressOrCastOf(inner).orElse(Some(inner)))
        case _ => None

  /** The pointer operand of a pointer addition or subtraction, as the C/C++ frontend tags it
    * (`add:<i>`/`sub:<i>`, the argument index of the pointer), also under casts (`(char *)(buf +
    * len)`); the distance between two pointers (`diff`) points to no object.
    */
  private def pointerOperandOf(call: Call): Option[Expression] =
      if call.name == Operators.cast then
        call.argument.l.lastOption.collect { case c: Call => c }.flatMap(pointerOperandOf)
      else
        call.tag.nameExact(Defines.PointerArithmeticTag).value.collectFirst {
            case v if v.startsWith("add:") || v.startsWith("sub:") => v.drop(4).toIntOption
        }.flatten.flatMap(call.argumentOption)

  /** Determine whether `use` is a part of `inElement`, e.g., use = `argv[0]` while inElement =
    * `argv`
    */
  private def isPart(use: StoredNode, inElement: StoredNode): Boolean =
      use match
        case call: Call if containerSet.contains(call.name) =>
            val bases = call.argument.headOption.toList.flatMap(baseChain)
            inElement match
              case param: MethodParameterIn =>
                  bases.exists(base => nodeToString(base).contains(param.name))
              case identifier: Identifier =>
                  bases.exists(base => nodeToString(base).contains(identifier.name))
              case _ => false
        case _ => false

  def isContainerAccess(call: Call): Boolean = containerSet.contains(call.name)

  /** The base of a container access, and - for JavaScript - the bases under it: `e.data.html` is a
    * part of `e` as much as `e.data` is. Elsewhere only the immediate base counts, as it always
    * has.
    */
  private def baseChain(base: Expression): List[Expression] =
      base match
        case inner: Call if matchBaseChain && containerSet.contains(inner.name) =>
            base :: inner.argument.headOption.toList.flatMap(baseChain)
        case _ => List(base)

  private def isAlias(use: StoredNode, inElement: StoredNode): Boolean =
      use match
        case useCall: Call =>
            inElement match
              case inCall: Call =>
                  val (useBase, useAccessPath) = toTrackedBaseAndAccessPathSimple(useCall)
                  val (inBase, inAccessPath)   = toTrackedBaseAndAccessPathSimple(inCall)
                  useBase == inBase && useAccessPath.matchAndDiff(
                    inAccessPath.elements
                  )._1 == MatchResult.EXACT_MATCH
              case _ => false
        case _ => false

  def uses(node: StoredNode): Set[StoredNode] =
    val n: Set[StoredNode] = node match
      case ret: Return => ret.astChildren.collect { case x: Expression => x }.toSet
      case GeneratorYield(yielded) =>
          yielded.astChildren.collect { case x: Expression => x }.toSet
      case call: Call                   => call.argument.filterNot(ImplicitReceiver.matches).toSet
      case paramOut: MethodParameterOut => Set(paramOut)
      case _                            => Set()
    n.filterNot(_.isInstanceOf[FieldIdentifier])

  /** Compares arguments of calls with incoming definitions to see if they refer to the same
    * variable
    */
  private def sameVariable(use: StoredNode, inElement: StoredNode): Boolean =
      inElement match
        case param: MethodParameterIn =>
            nodeToString(use).contains(param.name) || nodeToString(use).contains(param.code)
        case call: Call if indirectionAccessSet.contains(call.name) =>
            call.argumentOption(1).exists(x => nodeToString(use).contains(x.code))
        case call: Call =>
            nodeToString(use).contains(call.code)
        case identifier: Identifier =>
            nodeToString(use).contains(identifier.name) || nodeToString(use).contains(
              identifier.code
            )
        case _ => false

  private def nodeToString(node: StoredNode): Option[String] =
      node match
        case ident: Identifier     => Some(ident.name)
        case exp: Expression       => Some(exp.code)
        case p: MethodParameterIn  => Some(p.name)
        case p: MethodParameterOut => Some(p.name)
        case _                     => None
end UsageAnalyzer
