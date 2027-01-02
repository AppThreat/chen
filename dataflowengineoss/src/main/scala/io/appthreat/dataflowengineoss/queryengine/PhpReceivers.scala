package io.appthreat.dataflowengineoss.queryengine

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.ArgumentBinding.isPhp
import io.shiftleft.semanticcpg.utils.PhpCallbacks

import scala.annotation.tailrec
import scala.collection.mutable

/** Which methods can run on one PHP object.
  *
  * `$this->show()` in an abstract class is linked to the `show` of every subclass. A walk that came
  * from, or goes to, a method of one subclass on the same `$this` cannot pass through the `show` of
  * another: an object has one class, and of two classes it is an instance of, one inherits from the
  * other. Interfaces and traits are left out, as classes that are not related share those.
  */
private[queryengine] object PhpReceivers:

  /** For each class of the project its parents, to the top. Interfaces and traits have no entry. */
  private val parentsByGraph = java.util.Collections.synchronizedMap(
    new java.util.WeakHashMap[overflowdb.Graph, Map[String, Set[String]]]()
  )

  private def parents(graph: overflowdb.Graph): Map[String, Set[String]] =
      parentsByGraph.computeIfAbsent(
        graph,
        g =>
          val classes = new Cpg(g).typeDecl.isExternal(false).l
              .filterNot(td => td.code.startsWith("interface ") || td.code.startsWith("trait "))
          // two classes of one name are told apart by nothing, so nothing is said of them
          val direct = classes.groupBy(_.fullName).collect { case (name, List(td)) =>
              name -> td.inheritsFromTypeFullName.map(_.stripPrefix("\\")).toList
          }
          direct.keys.map { name =>
            val seen  = mutable.LinkedHashSet.empty[String]
            val queue = mutable.Queue(name)
            while queue.nonEmpty do
              direct.getOrElse(queue.dequeue(), Nil).foreach(p => if seen.add(p) then queue += p)
            name -> seen.toSet
          }.toMap
      )

  /** The methods of classes, by name. */
  private val methodsByGraph = java.util.Collections.synchronizedMap(
    new java.util.WeakHashMap[overflowdb.Graph, Map[String, List[Method]]]()
  )

  /** The methods that may run in place of `method`, since a class that inherits from the class of
    * it has its own, or nothing where the classes are not known.
    */
  def overriding(method: Method): Option[List[Method]] =
      if !method.fullName.contains("->") && !method.fullName.contains("::") then Some(Nil)
      else
        val known = parents(method.graph)
        classOf(method).filter(known.contains).map { cls =>
            methodsByGraph.computeIfAbsent(
              method.graph,
              g => new Cpg(g).typeDecl.isExternal(false).method.l.groupBy(_.name)
            ).getOrElse(method.name, Nil).filter(other =>
                classOf(other).exists(c => c != cls && known.get(c).forall(_.contains(cls)))
            )
        }

  /** Whether one object can be an instance of both, as far as is known. */
  private def mayShareObject(graph: overflowdb.Graph, a: String, b: String): Boolean =
    val known = parents(graph)
    a == b || !known.contains(a) || !known.contains(b) || known(a).contains(b) ||
    known(b).contains(a)

  private def isOnThis(call: Call): Boolean =
      call.argumentOption(0).exists {
          case i: Identifier => i.name == "this"
          case _             => false
      } && PhpCallbacks.of(call).isEmpty

  private val Constructor = "__construct"

  private def classOf(method: Method): Option[String] = method.typeDecl.map(_.fullName)

  /** The class the object has that a call is made on, where the call says it. */
  private def classOfReceiver(call: Call): Option[String] =
      if isOnThis(call) then classOf(call.method)
      else
        call.argumentOption(0).flatMap {
            case i: Identifier => Some(i.typeFullName)
            // `(new C)->m()`
            case made: Block => made.astChildren.isCall.nameExact(Constructor).methodFullName
                    .map(_.stripSuffix(s"->$Constructor")).headOption
            case _ => None
        }

  /** The classes that the object of the method at the head of `path` is an instance of, by the
    * methods that the path enters on it through `$this->m()`.
    */
  private def classesOnPath(path: SharedPath): List[String] =
    @tailrec
    def from(before: AstNode, rest: SharedPath, method: Method, found: List[String]): List[String] =
        if rest.isEmpty then found
        else
          rest.head.node match
            case param: MethodParameterIn =>
                val entered = param.method
                val call = before match
                  case argument: Expression => argument.inCall.nextOption()
                  case _                    => None
                if call.exists(c =>
                      c.method == method && isOnThis(c) && c._callOut.contains(entered)
                  )
                then from(param, rest.tail, entered, classOf(entered).toList ++ found)
                else found
            case node => from(node, rest.tail, method, found)
    path.head.node match
      case param: MethodParameterIn =>
          from(param, path.tail, param.method, classOf(param.method).toList)
      case _ => Nil
  end classesOnPath

  /** Whether the parameter at the head of `path` can be given `argument`. */
  def canPass(argument: Expression, path: SharedPath): Boolean =
      !isPhp(argument) || argument.inCall.nextOption().forall { call =>
          classOfReceiver(call).forall(cls =>
              classesOnPath(path).forall(mayShareObject(argument.graph, cls, _))
          )
      }

  /** Whether `call` can run `callee`, after `callSites` led to the method with the call. */
  def canRun(call: Call, callee: Method, callSites: List[Call]): Boolean =
      callSites.isEmpty || !isPhp(call) || !isOnThis(call) || classOf(callee).forall { cls =>
        @tailrec
        def isPossible(in: Method, sites: List[Call]): Boolean =
            sites match
              case site :: outer if site._callOut.contains(in) =>
                  classOfReceiver(site).forall(mayShareObject(call.graph, cls, _)) &&
                  (!isOnThis(site) || isPossible(site.method, outer))
              case _ => true
        isPossible(call.method, callSites)
      }
end PhpReceivers
