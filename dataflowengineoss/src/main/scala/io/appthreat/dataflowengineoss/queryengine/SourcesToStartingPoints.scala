package io.appthreat.dataflowengineoss.queryengine

import io.appthreat.dataflowengineoss.globalFromLiteral
import io.appthreat.x2cpg.Defines
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.{GeneratedNodeStarterExt, Operators}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.ArgumentBinding
import io.shiftleft.semanticcpg.language.operatorextension.{allAssignmentTypes, allFieldAccessTypes}
import io.shiftleft.semanticcpg.utils.MemberAccess.isFieldAccess
import org.slf4j.LoggerFactory

import java.util.concurrent.{ForkJoinPool, ForkJoinTask, RecursiveTask, RejectedExecutionException}
import scala.util.{Failure, Success, Try}

case class StartingPointWithSource(startingPoint: CfgNode, source: StoredNode)

object SourcesToStartingPoints:

  private val log = LoggerFactory.getLogger(SourcesToStartingPoints.getClass)

  def sourceTravsToStartingPoints[NodeType](sourceTravs: IterableOnce[NodeType]*)
    : List[StartingPointWithSource] =
    val fjp = new ForkJoinPool(numberOfThreads(Runtime.getRuntime.availableProcessors()))
    try
      fjp.invoke(new SourceTravsToStartingPointsTask(sourceTravs*)).distinct
    catch
      case e: RejectedExecutionException =>
          log.error("Unable to execute 'SourceTravsToStartingPoints` task", e); List()
    finally
      fjp.shutdown()

  /** Half of the processors, but never none: a pool cannot be made with no threads. */
  private[queryengine] def numberOfThreads(processors: Int): Int = math.max(1, processors / 2)

class SourceTravsToStartingPointsTask[NodeType](sourceTravs: IterableOnce[NodeType]*)
    extends RecursiveTask[List[StartingPointWithSource]]:

  private val log = LoggerFactory.getLogger(this.getClass)

  override def compute(): List[StartingPointWithSource] =
    val sources: List[StoredNode] = sourceTravs
        .flatMap(_.iterator.toList)
        .collect { case n: StoredNode => n }
        .dedup
        .toList
        .sortBy(_.id)
    val tasks = sources.map(src => (src, new SourceToStartingPoints(src).fork()))
    tasks.flatMap { case (src, t: ForkJoinTask[List[CfgNode]]) =>
        Try(t.get()).orElse(Try(new SourceToStartingPoints(src).compute())) match
          // One synchronous retry: these tasks only read the graph, and a transient loss of
          // the race against another thread's lazy deserialization of the same adjacency would
          // otherwise drop the source's starting points - and with them every flow rooted at
          // that source - silently, a different handful per run. A source that fails twice is
          // still dropped, but logged, and identically on every run.
          case Failure(e) =>
              // Twice, now - the message says so, because "unable to complete" read as a
              // first-attempt hiccup and this is a source whose every flow is absent from the
              // analysis.
              log.error(
                s"'SourceToStartingPoints' failed twice for source ${src.label} (id ${src.id()}); " +
                    "no flow rooted at it is in the analysis",
                e
              )
              List()
          case Success(startingPoints) => startingPoints.map(s => StartingPointWithSource(s, src))
    }
  end compute
end SourceTravsToStartingPointsTask

/** The code below deals with member variables, and specifically with the situation where literals
  * that initialize static members are passed to `reachableBy` as sources. In this case, we
  * determine the first usages of this member in each method, traversing the AST from left to right.
  * This isn't fool-proof, e.g., goto-statements would be problematic, but it works quite well in
  * practice.
  */
class SourceToStartingPoints(src: StoredNode) extends RecursiveTask[List[CfgNode]]:

  private val cpg = Cpg(using src.graph())

  override def compute(): List[CfgNode] = sourceToStartingPoints(src)

  private def sourceToStartingPoints(src: StoredNode): List[CfgNode] =
      src match
        case methodReturn: MethodReturn =>
            methodReturn.method.callIn.l
        case lit: Literal =>
            List(lit) ++ usages(
              targetsToClassIdentifierPair(literalToInitializedMembers(lit))
            ) ++ globalFromLiteral(lit)
        case member: Member =>
            usages(targetsToClassIdentifierPair(List(member)))
        case x: Declaration =>
            List(x).collectAll[CfgNode].toList
        case x: Identifier =>
            (withFieldAndIndexAccesses(
              List(x).collectAll[CfgNode].toList ++ x.refsTo.collectAll[Local].flatMap(
                sourceToStartingPoints
              )
            ) ++ x.refsTo.capturedByMethodRef.referencedMethod.flatMap(m =>
                usagesForName(x.name, m)
            )).flatMap {
                case x: Call => sourceToStartingPoints(x)
                case x       => List(x)
            }
        case x: Call =>
            (x._receiverIn.l :+ x).collect { case y: CfgNode => y }
        case x => List(x).collect { case y: CfgNode => y }

  private def withFieldAndIndexAccesses(nodes: List[CfgNode]): List[CfgNode] =
      nodes.flatMap {
          // In PHP the data dependence edges lead from the variable to the later reads of its
          // elements, and not to those before it or after a new value.
          case identifier: Identifier if ArgumentBinding.isPhp(identifier) => List(identifier)
          case identifier: Identifier =>
              List(identifier) ++ fieldAndIndexAccesses(identifier)
          case x => List(x)
      }

  private def fieldAndIndexAccesses(identifier: Identifier): List[CfgNode] =
      identifier.method._identifierViaContainsOut
          .nameExact(identifier.name)
          .inCall
          .collect { case c if isFieldAccess(c.name) => c }
          .l

  private def usages(pairs: List[(TypeDecl, AstNode)]): List[CfgNode] =
      pairs.flatMap { case (typeDecl, astNode) =>
          val nonConstructorMethods = methodsRecursively(typeDecl).iterator
              .whereNot(_.nameExact(
                Defines.StaticInitMethodName,
                Defines.ConstructorMethodName,
                "__init__"
              ))
              .l

          val usagesInSameClass =
              nonConstructorMethods.flatMap { m => firstUsagesOf(astNode, m, typeDecl) }

          // Only a method whose AST holds a field access naming the field can contribute, and
          // those are found by walking up from the field's identifiers rather than down the AST
          // of every method in the graph, for every member a source initialises. The surviving
          // methods are still visited in `cpg.method` order with the original per-method query,
          // so the result is unchanged.
          val fieldName = astNode match
            case identifier: Identifier           => Some(identifier.name)
            case fieldIdentifier: FieldIdentifier => Some(fieldIdentifier.canonicalName)
            case _                                => None
          val candidateMethods = fieldName.map(methodsWithFieldAccessNaming).getOrElse(Set.empty)
          val usagesInOtherClasses =
              if candidateMethods.isEmpty then Nil
              else
                cpg.method.filter(m => candidateMethods.contains(m.id())).flatMap { m =>
                    m.fieldAccess
                        .or(
                          _.argument(1).isIdentifier.typeFullNameExact(typeDecl.fullName),
                          _.argument(1).isTypeRef.typeFullNameExact(typeDecl.fullName)
                        )
                        .where { x =>
                            astNode match
                              case identifier: Identifier =>
                                  x.argument(2).isFieldIdentifier.canonicalNameExact(
                                    identifier.name
                                  )
                              case fieldIdentifier: FieldIdentifier =>
                                  x.argument(2).isFieldIdentifier.canonicalNameExact(
                                    fieldIdentifier.canonicalName
                                  )
                              case _ => Iterator.empty
                        }
                        .takeWhile(notLeftHandOfAssignment)
                        .headOption
                }.l
          usagesInSameClass ++ usagesInOtherClasses
      }

  /** Ids of the methods whose AST (`m.ast`, nested methods included) contains a field-access call
    * one of whose arguments is a field identifier with this canonical name - a superset of the
    * methods `usages` can find a usage in, since it requires `argument(2)` to be such an
    * identifier.
    */
  private def methodsWithFieldAccessNaming(name: String): Set[Long] =
    val visited = scala.collection.mutable.HashSet.empty[Long]
    val methods = Set.newBuilder[Long]
    val work    = scala.collection.mutable.Stack.empty[AstNode]
    GeneratedNodeStarterExt(cpg).fieldIdentifier.canonicalNameExact(name).foreach { fi =>
        fi._argumentIn.foreach {
            case c: Call if allFieldAccessTypes.contains(c.name) => work.push(c)
            case _                                               =>
        }
    }
    while work.nonEmpty do
      val node = work.pop()
      if visited.add(node.id()) then
        if node.isInstanceOf[Method] then methods += node.id()
        node._astIn.foreach {
            case parent: AstNode => work.push(parent)
            case _               =>
        }
    methods.result()
  end methodsWithFieldAccessNaming

  /** For given method, determine the first usage of the given expression.
    */
  private def firstUsagesOf(astNode: AstNode, m: Method, typeDecl: TypeDecl): List[Expression] =
      astNode match
        case member: Member =>
            usagesForName(member.name, m)
        case identifier: Identifier =>
            usagesForName(identifier.name, m)
        case fieldIdentifier: FieldIdentifier =>
            val fieldIdentifiers =
                m.ast.isFieldIdentifier.sortBy(x => (x.lineNumber, x.columnNumber)).l
            fieldIdentifiers
                .canonicalNameExact(fieldIdentifier.canonicalName)
                .inFieldAccess
                // TODO `isIdentifier` seems to limit us here
                .where(_.argument(1).isIdentifier.or(
                  _.nameExact("this", "self"),
                  _.typeFullNameExact(typeDecl.fullName)
                ))
                .takeWhile(notLeftHandOfAssignment)
                .l
        case _ => List()

  private def usagesForName(name: String, m: Method): List[Expression] =
    val identifiers      = m.ast.isIdentifier.sortBy(x => (x.lineNumber, x.columnNumber)).l
    val identifierUsages = identifiers.nameExact(name).takeWhile(notLeftHandOfAssignment).l
    val fieldIdentifiers = m.ast.isFieldIdentifier.sortBy(x => (x.lineNumber, x.columnNumber)).l
    val thisRefs         = Seq("this", "self") ++ m.typeDecl.name.headOption.toList
    val fieldAccessUsages = fieldIdentifiers.isFieldIdentifier
        .canonicalNameExact(name)
        .inFieldAccess
        .where(_.argument(1).codeExact(thisRefs*))
        .takeWhile(notLeftHandOfAssignment)
        .l
    (identifierUsages ++ fieldAccessUsages).headOption.toList

  /** For a literal, determine if it is used in the initialization of any member variables. Return
    * list of initialized members. An initialized member is either an identifier or a
    * field-identifier.
    */
  private def literalToInitializedMembers(lit: Literal): List[Expression] =
      lit.inAssignment
          .or(
            _.method.nameExact(
              Defines.StaticInitMethodName,
              Defines.ConstructorMethodName,
              "__init__"
            ),
            // in language such as Python, where assignments for members can be directly under a type decl
            _.method.typeDecl
          )
          .target
          .flatMap {
              case identifier: Identifier
                  // If these are the same, then the parent method is the module-level type
                  if Option(
                    identifier.method.fullName
                  ) == identifier.method.typeDecl.fullName.headOption ||
                      // If a member shares the name of the identifier then we consider this as a member
                      lit.method.typeDecl.member.name.toSet.contains(identifier.name) =>
                  List(identifier)
              case call: Call if call.name == Operators.fieldAccess =>
                  call.ast.isFieldIdentifier.l
              case _ => List[Expression]()
          }
          .l

  private def methodsRecursively(typeDecl: TypeDecl): List[Method] =
    def methods(x: AstNode): List[Method] =
        x match
          case m: Method => m :: m.astMinusRoot.isMethod.flatMap(methods).l
          case _         => List()
    typeDecl.method.flatMap(methods).l

  private def isTargetInAssignment(identifier: Identifier): List[Identifier] =
      identifier.start.argumentIndex(1).where(_.inAssignment).l

  private def notLeftHandOfAssignment(x: Expression): Boolean =
      !(x.argumentIndex == 1 && x.inCall.exists(y => allAssignmentTypes.contains(y.name)))

  private def targetsToClassIdentifierPair(targets: List[AstNode]): List[(TypeDecl, AstNode)] =
      targets.flatMap {
          case expr: Expression =>
              expr.method.typeDecl.map { typeDecl => (typeDecl, expr) }
          case member: Member =>
              member.typeDecl.map { typeDecl => (typeDecl, member) }
      }
end SourceToStartingPoints
