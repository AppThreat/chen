package io.appthreat.x2cpg.passes.callgraph

import io.appthreat.x2cpg.Defines.DynamicCallUnknownFullName
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.{
    Call,
    Expression,
    Identifier,
    Local,
    Method,
    TypeDecl
}
import io.shiftleft.codepropertygraph.generated.{
    DispatchTypes,
    EdgeTypes,
    Languages,
    ModifierTypes,
    Operators,
    PropertyNames
}
import io.appthreat.x2cpg.passes.linking.SymbolIndex
import io.shiftleft.passes.CpgPass
import io.shiftleft.semanticcpg.language.*
import overflowdb.{NodeDb, NodeRef}
import overflowdb.BatchedUpdate.DiffGraphBuilder
import scala.collection.mutable
import scala.jdk.CollectionConverters.*

/** @param symbolIndex
  *   when supplied (e.g. by [[io.appthreat.x2cpg.passes.linking.StitchPass]] running a shared
  *   stitch), the `typeMap` / `methodMap` are derived from the prebuilt index instead of
  *   re-traversing the graph. The default `None` reproduces the original whole-graph behaviour
  *   exactly, so frontends that run this pass standalone are unaffected.
  */
class DynamicCallLinker(cpg: Cpg, symbolIndex: Option[SymbolIndex] = None) extends CpgPass(cpg):

  import DynamicCallLinker.*

  private lazy val typeMap: Map[String, TypeDecl] =
      symbolIndex.map(_.typeDeclMap).getOrElse(cpg.typeDecl.map(td => td.fullName -> td).toMap)

  private lazy val methodMap: Map[String, Method] =
      symbolIndex.map(_.nonOperatorMethodMap).getOrElse(
        cpg.method
            .filterNot(_.name.startsWith("<operator>"))
            .map(m => m.fullName -> m).toMap
      )

  private val methodCandidatesByFullName = mutable.Map.empty[String, mutable.LinkedHashSet[String]]
  private val subclassCache              = mutable.Map.empty[String, mutable.LinkedHashSet[String]]
  private val superclassCache            = mutable.Map.empty[String, mutable.LinkedHashSet[String]]

  override def run(dstGraph: DiffGraphBuilder): Unit =
    if !cpg.call.exists(_.dispatchType == DispatchTypes.DYNAMIC_DISPATCH) then return

    buildMethodCandidates()
    subclassCache.clear()

    val dynamicCalls = cpg.call
        .where(_.dispatchTypeExact(DispatchTypes.DYNAMIC_DISPATCH))
        .l

    dynamicCalls.foreach { call =>
        try
          linkDynamicCall(call, dstGraph)
        catch
          case ex: Exception =>
              System.err.println(s"Error linking dynamic call ${call.code}: ${ex.getMessage}")
    }

  private def buildMethodCandidates(): Unit =
      for
        typeDecl <- cpg.typeDecl
        method   <- typeDecl._methodViaAstOut
      do
        val methodName = method.fullName
        val candidates = allSubclasses(typeDecl.fullName).flatMap(staticLookup(_, method))
        if candidates.nonEmpty then
          methodCandidatesByFullName.put(methodName, candidates)

  private def allSubclasses(typeDeclFullName: String): mutable.LinkedHashSet[String] =
      inheritanceTraversal(typeDeclFullName, subclassCache, inSuperDirection = false)

  private def allSuperClasses(typeDeclFullName: String): mutable.LinkedHashSet[String] =
      inheritanceTraversal(typeDeclFullName, superclassCache, inSuperDirection = true)

  private def inheritanceTraversal(
    typDeclFullName: String,
    cache: mutable.Map[String, mutable.LinkedHashSet[String]],
    inSuperDirection: Boolean
  ): mutable.LinkedHashSet[String] =
      cache.get(typDeclFullName) match
        case Some(classes) => classes
        case None =>
            val total = cpg.typeDecl
                .fullNameExact(typDeclFullName)
                .headOption
                .map(t => traverseInheritance(t, inSuperDirection))
                .getOrElse(mutable.LinkedHashSet.empty[String])
            cache.put(typDeclFullName, total)
            total

  private def traverseInheritance(
    current: TypeDecl,
    up: Boolean,
    visited: mutable.Set[TypeDecl] = mutable.Set.empty
  ): mutable.LinkedHashSet[String] =
    if visited.contains(current) then return mutable.LinkedHashSet.empty
    visited += current

    val nextNodes = if up then
      current.inheritsFromOut.referencedTypeDecl
    else
      cpg.typ.fullNameExact(current.fullName).flatMap(_.inheritsFromIn).collectAll[TypeDecl]

    val result = mutable.LinkedHashSet(current.fullName)
    nextNodes.foreach(t => result ++= traverseInheritance(t, up, visited))
    result

  /** The override of `baseMethod` in `subclass`, if it declares one.
    *
    * An exact signature match is the answer whenever there is one. When there is not, the usual
    * reason is a generic supertype: `Box[T].put(Object)` is implemented by `StringBox.put(String)`,
    * and the compiler bridges the two. Requiring an exact match there loses the edge into every
    * implementation of a generic interface - `Comparator`, `Function`, `Consumer`, a typed
    * repository - which is most of the interfaces worth following. So a same-name, same-arity
    * candidate stands in for the bridge method, but only when it is the ONLY one: with several
    * same-arity overloads there is nothing to distinguish them by, and guessing would attach the
    * call to a body it may never reach.
    */
  private def staticLookup(subclass: String, baseMethod: Method): Option[String] =
      typeMap.get(subclass) match
        case Some(sc) if isCppDestructor(baseMethod) =>
            // a C++ destructor is overridden by the subclass's destructor, which is named after
            // the subclass
            sc._methodViaAstOut.filter(isCppDestructor).fullName.headOption
        case Some(sc) =>
            val sameName =
                sc._methodViaAstOut.nameExact(baseMethod.name).filter(isOfSameKind(_, baseMethod)).l
            sameName.find(_.signature == baseMethod.signature).map(_.fullName).orElse {
                sameName.filter(m =>
                    parameterCount(m.signature) == parameterCount(
                      baseMethod.signature
                    )
                ) match
                  case List(single) => Some(single.fullName)
                  case _            => None
            }
        case None => None

  private lazy val isRuby: Boolean =
      cpg.metaData.language.headOption.contains(Languages.RUBYSRC)

  /** A Ruby class can have `def self.call` and `def call`, which have no signature to tell them
    * apart. One never overrides the other.
    */
  private def isOfSameKind(method: Method, other: Method): Boolean =
      !isRuby || isStatic(method) == isStatic(other)

  private def isStatic(method: Method): Boolean =
      method._modifierViaAstOut.exists(_.modifierType == ModifierTypes.STATIC)

  private def isCppDestructor(method: Method): Boolean =
      method.name.startsWith("~") && method.name.length > 1

  /** The number of parameters a `returnType(paramType, ..)` signature declares. */
  private def parameterCount(signature: String): Int =
    val open = signature.indexOf('(')
    if open < 0 || !signature.endsWith(")") then -1
    else
      val params = signature.substring(open + 1, signature.length - 1)
      if params.isEmpty then 0
      else
        // Split on top-level commas only, so a generic parameter type keeps its own.
        var depth = 0
        var count = 1
        params.foreach {
            case '<' => depth += 1
            case '>' => depth -= 1
            case ',' => if depth == 0 then count += 1
            case _   =>
        }
        count

  private def resolveCallInSuperClasses(call: Call): Boolean =
      call.methodFullName match
        case "<operator>.indirectFieldAccess" => resolveIndirectFieldAccess(call)
        case _                                => resolveRegularMethodInSuperclass(call)

  private def resolveRegularMethodInSuperclass(call: Call): Boolean =
    val (fullName, signature) = splitMethodSignature(call)
    // Only the trailing `.name` is the method: `replace` would also strike a package segment that
    // happens to share the method's name, turning `com.log.Child.log` into `com.Child` and losing
    // every inherited-method edge in such a package.
    val typeDeclFullName = fullName.stripSuffix(s".${call.name}")
    lazy val named       = methodMap.get(call.methodFullName)
    val candidates = cpg.typeDecl
        .fullNameExact(allSuperClasses(typeDeclFullName).toIndexedSeq*)
        .astChildren
        .isMethod
        .nameExact(call.name)
        .filter(m => !isRuby || named.forall(isOfSameKind(m, _)))
        .and(_.signatureExact(signature))
        .fullName
        .l

    if candidates.nonEmpty then
      methodCandidatesByFullName.put(
        call.methodFullName,
        methodCandidatesByFullName.getOrElse(
          call.methodFullName,
          mutable.LinkedHashSet.empty
        ) ++ candidates
      )
      true
    else false
  end resolveRegularMethodInSuperclass

  private def resolveIndirectFieldAccess(call: Call): Boolean =
    val calledMethodName = call.argument.last.code
    val fieldTypes       = call.argument.head.typ.l

    fieldTypes.foreach { ft =>
      val subTypes = allSubclasses(ft.fullName).filterNot(_ == ft.fullName)
      if subTypes.nonEmpty then
        val candidateMethods = cpg.typeDecl
            .fullNameExact(subTypes.toIndexedSeq*)
            .astChildren
            .isMethod
            .name(calledMethodName)
            .fullName
            .l
        if candidateMethods.nonEmpty then
          methodCandidatesByFullName.put(
            calledMethodName,
            methodCandidatesByFullName.getOrElse(
              calledMethodName,
              mutable.LinkedHashSet.empty
            ) ++ candidateMethods
          )
    }
    true
  end resolveIndirectFieldAccess

  private def splitMethodSignature(call: Call): (String, String) =
    val fullName = call.methodFullName
    val idx = if fullName.contains(":") then
      fullName.lastIndexOf(":")
    else
      fullName.lastIndexOf(".")
    (fullName.take(idx), fullName.drop(idx + 1))

  private def linkDynamicCall(call: Call, dstGraph: DiffGraphBuilder): Unit =
    if !isValidCall(call) then return

    val resolved = resolveCallInSuperClasses(call)
    val methodNameToUse = if call.methodFullName.startsWith("<operator>") && resolved then
      call.argument.last.code
    else
      call.methodFullName

    methodCandidatesByFullName.get(methodNameToUse) match
      case Some(targets) =>
          val existingEdges = call.callOut.fullName.toSetImmutable
          val targetMethods = targets.flatMap(resolveMethod).toSet

          val (externalMethods, internalMethods) = targetMethods.partition(_.isExternal)
          val allTargets = if externalMethods.nonEmpty && internalMethods.nonEmpty then
            internalMethods
          else
            targetMethods
          // a receiver created as one class reaches that class's override alone
          val finalTargets = constructedClassOf(call)
              .flatMap(cls => overrideFor(cls, allTargets))
              .map(Set(_))
              .getOrElse(allTargets)

          finalTargets.foreach { tgt =>
              if !existingEdges.contains(tgt.fullName) then
                dstGraph.addEdge(call, tgt, EdgeTypes.CALL)
              else
                fallbackToStaticResolution(call, dstGraph)
          }
      case None =>
          fallbackToStaticResolution(call, dstGraph)
    end match
  end linkDynamicCall

  private lazy val isCpp: Boolean =
      cpg.metaData.language.headOption.exists(l => l == Languages.NEWC || l == Languages.C)

  private lazy val classesByName: Map[String, String] =
      cpg.typeDecl.isExternal(false).l.groupBy(_.name).collect { case (name, List(td)) =>
          name -> td.fullName
      }

  /** In C++, the class the receiver of a virtual call was created as, when every value its variable
    * is given in the function creates an object of one class: `Base *b = new Derived;`, `const Base
    * &b = Derived();`.
    */
  private def constructedClassOf(call: Call): Option[String] =
      if !isCpp then None
      else
        call.argumentOption(0).collect { case id: Identifier => id }.flatMap { receiver =>
            receiver._refOut.collectFirst { case l: Local => l }.flatMap { local =>
              val created = receiver.method.ast.isCall.nameExact(Operators.assignment).filter(
                _.argumentOption(1).exists {
                    case target: Identifier => target._refOut.exists(_ == local)
                    case _                  => false
                }
              ).map(_.argumentOption(2).flatMap(classCreatedBy)).l.distinct
              created match
                case List(Some(cls)) => Some(cls)
                case _               => None
            }
        }

  private def classCreatedBy(value: Expression): Option[String] =
      value match
        case c: Call if c.name == CppNew =>
            Option(c.typeFullName).map(_.stripSuffix("*").trim).filter(typeMap.contains)
        // `Derived()`, a temporary of the class
        case c: Call => classesByName.get(c.name)
        case _       => None

  /** The target declared by the class or by the nearest of its base classes that declares one. */
  private def overrideFor(cls: String, targets: Set[Method]): Option[Method] =
      allSuperClasses(cls).iterator.flatMap(owner =>
          targets.find(t => t.fullName.takeWhile(_ != ':').stripSuffix(s".${t.name}") == owner)
      ).nextOption()

  private def isValidCall(call: Call): Boolean =
      call.methodFullName != "<empty>" &&
          call.methodFullName != DynamicCallUnknownFullName

  private def resolveMethod(fullName: String): Option[Method] =
      if cpg.graph.indexManager.isIndexed(PropertyNames.FULL_NAME) then
        methodFullNameToNode(fullName)
      else
        cpg.method.fullNameExact(fullName).headOption

  private def fallbackToStaticResolution(call: Call, dstGraph: DiffGraphBuilder): Unit =
      methodMap.get(call.methodFullName) match
        case Some(target) => dstGraph.addEdge(call, target, EdgeTypes.CALL)
        case None         =>

  private def methodFullNameToNode(fullName: String): Option[Method] =
      nodesWithFullName(fullName).collectFirst { case m: Method => m }

  private def nodesWithFullName(name: String): Iterable[NodeRef[? <: NodeDb]] =
      cpg.graph.indexManager.lookup(PropertyNames.FULL_NAME, name).asScala
end DynamicCallLinker

object DynamicCallLinker:
  /** The call the C++ frontend writes for a `new` expression, typed as a pointer to the class. */
  private val CppNew = "<operator>.new"
