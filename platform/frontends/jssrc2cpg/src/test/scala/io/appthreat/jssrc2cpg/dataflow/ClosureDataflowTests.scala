package io.appthreat.jssrc2cpg.dataflow

import io.appthreat.dataflowengineoss.language.*
import io.appthreat.dataflowengineoss.passes.reachingdef.ReachingDefPass
import io.appthreat.jssrc2cpg.testfixtures.DataFlowCodeToCpgSuite
import io.shiftleft.codepropertygraph.generated.ModifierTypes
import io.shiftleft.codepropertygraph.generated.EdgeTypes
import io.shiftleft.codepropertygraph.generated.nodes.NewMethodRef
import io.shiftleft.semanticcpg.language.*
import overflowdb.BatchedUpdate
import io.shiftleft.semanticcpg.language.{ICallResolver, NoResolve}

/** Values that reach a closure through `this`, a captured parameter or a captured local. Every sink
  * is `exec`, and each one is named by the line it is on.
  */
class ClosureDataflowTests extends DataFlowCodeToCpgSuite:

  private given ICallResolver = NoResolve

  private def linesReached(cpg: io.shiftleft.codepropertygraph.Cpg): Set[Int] =
      cpg.call.nameExact("exec").l.filter { sink =>
          sink.argument(1).start.reachableByFlows(cpg.call.nameExact("source")).nonEmpty
      }.flatMap(_.lineNumber.map(_.toInt)).toSet

  "what a function reads off `this`" should {
      val cpg = code("""
          |class A {
          |  nested() {
          |    this.a = source();
          |    setTimeout(() => { setTimeout(() => exec(this.a)); });
          |  }
          |  own() {
          |    this.b = source();
          |    setTimeout(function () { exec(this.b); });
          |  }
          |  destructured() {
          |    this.c = source();
          |    setTimeout(() => { const { c } = this; exec(c); });
          |  }
          |  destructuredDeeper() {
          |    this.d = { e: source() };
          |    setTimeout(() => { const { d: { e } } = this; exec(e); });
          |  }
          |  destructuredOther() {
          |    this.f = source();
          |    setTimeout(() => { const { g } = this; exec(g); });
          |  }
          |  overwritten() {
          |    this.h = source();
          |    this.h = 'ls';
          |    setTimeout(() => exec(this.h));
          |  }
          |}
          |""".stripMargin)

      "follow the arrow functions around it" in {
          linesReached(cpg) should contain(5)
      }

      "not be taken from the method around a `function`" in {
          linesReached(cpg) should not contain 9
      }

      "follow a destructuring of `this`" in {
          linesReached(cpg) should contain.allOf(13, 17)
      }

      "not give a destructured field the value of another one" in {
          linesReached(cpg) should not contain 21
      }

      "be what the field holds where the arrow function is written" in {
          linesReached(cpg) should not contain 26
      }
  }

  "an arrow function" should {
      val cpg = code("""
          |const a = (x = () => 1) => x;
          |function b(x = () => 1) { return "=>"; }
          |class C {
          |  field = async () => 1;
          |  method() { return (y) => ({ z: "=>" }); }
          |}
          |""".stripMargin)

      "be marked as one, whatever its text holds" in {
          def isArrow(line: Int) = cpg.method.internal.lineNumber(line)
              .filter(_.modifier.modifierTypeExact("LAMBDA").nonEmpty).size
          isArrow(2) shouldBe 2
          // the default of `b`, but not `b`
          isArrow(3) shouldBe 1
          cpg.method.nameExact("b").modifier.modifierType.l shouldBe List(ModifierTypes.VIRTUAL)
          cpg.method.nameExact("method").modifier.modifierType.l shouldBe
              List(ModifierTypes.VIRTUAL)
          isArrow(5) shouldBe 1
          isArrow(6) shouldBe 1
      }
  }

  "a parameter a closure reads" should {
      val cpg = code("""
          |function whole([file]) { setTimeout(() => exec(file)); }
          |function second([first, file]) { setTimeout(() => exec(file)); }
          |function others([first, ...more]) { setTimeout(() => exec(more)); }
          |function defaulted({ file = 'x', mode = 'y' } = {}) { setTimeout(() => exec(file)); }
          |function renamed({ a: file } = {}) { setTimeout(() => exec(file)); }
          |function inner({ a: { file } } = {}) { setTimeout(() => exec(file)); }
          |function listed([file] = []) { setTimeout(() => exec(file)); }
          |function left({ a, ...more } = {}) { setTimeout(() => exec(more)); }
          |function kept({ a, ...more }) { setTimeout(() => exec(more)); }
          |function rest(...files) { setTimeout(() => exec(files[0])); }
          |function shadowed(file = 'x') { setTimeout(() => { const file = 'ls'; exec(file); }); }
          |function constant({ file } = {}) { const other = 'ls'; setTimeout(() => exec(other)); }
          |function run() {
          |  whole([source()]);
          |  second(['a', source()]);
          |  others(['a', source()]);
          |  defaulted({ file: source() });
          |  renamed({ a: source() });
          |  inner({ a: { file: source() } });
          |  listed([source()]);
          |  left({ b: source() });
          |  kept(source());
          |  rest(source());
          |  shadowed(source());
          |  constant({ file: source() });
          |}
          |""".stripMargin)

      "follow an array pattern" in {
          linesReached(cpg) should contain.allOf(2, 3, 4)
      }

      "follow a pattern with a default" in {
          linesReached(cpg) should contain.allOf(5, 6, 7, 8, 9)
      }

      "follow a rest parameter and a rest element" in {
          linesReached(cpg) should contain.allOf(10, 11)
      }

      "not reach a local of the same name or a constant beside it" in {
          linesReached(cpg) should contain noneOf (12, 13)
      }
  }

  "a page a closure builds from the text of a file" should {
      val cpg = code("""
          |function page() {
          |  return (req, res) => {
          |    readFile('page.pug', function (err, buf) {
          |      let template = buf.toString();
          |      template = template.replace(/_bg_/g, theme.bg);
          |      const fn = compile(template);
          |      let compiled = fn();
          |      compiled = compiled.replace('<s></s>', '<s>' + subtitles() + '</s>');
          |      res.send(compiled);
          |    });
          |  };
          |}
          |""".stripMargin)
      def send = cpg.call.nameExact("send").argument(1)

      "carry the file into the page that is sent" in {
          send.reachableByFlows(cpg.parameter.nameExact("buf")).size should be > 0
      }

      "carry the other text put into it" in {
          send.reachableByFlows(cpg.call.nameExact("subtitles")).size should be > 0
      }

      "not take the response of the outer function for that text" in {
          cpg.call.nameExact("compile").argument(1)
              .reachableByFlows(cpg.parameter.nameExact("res")).size shouldBe 0
      }
  }

  "a typed parameter" should {
      val cpg = code(
        """
          |declare function overload(...parts: string[]): void;
          |function typed(...files: string[]) { setTimeout((): Promise<void> => exec(files[0])); }
          |class C {
          |  constructor(private name = 'x') { setTimeout(() => exec(name)); }
          |}
          |function sliced<T>(value: T = null) { setTimeout(<U,>(u: U): void => { exec(value); }); }
          |function run() { typed(source()); new C(source()); sliced(source()); }
          |""".stripMargin,
        "typed.ts"
      )

      "be named without its type" in {
          cpg.method.nameExact("typed").parameter.name.l shouldBe List("this", "files")
      }

      "be followed into an arrow function" in {
          linesReached(cpg) should contain.allOf(3, 5, 7)
      }
  }

  "an element with a default and a rest pattern" should {
      val cpg = code("""
          |function held([a = 'x']) { setTimeout(() => exec(a)); }
          |function read([a = 'x']) { exec(a); }
          |function beside([a = 'x']) { const b = 'ls'; setTimeout(() => exec(b)); }
          |function list(...[a, b]) { setTimeout(() => exec(b)); }
          |function listRead(...[a, b]) { exec(a); }
          |function listBeside(...[a, b]) { const c = 'ls'; setTimeout(() => exec(c)); }
          |function object(...{ length }) { setTimeout(() => exec(length)); }
          |function objectRead(...{ length }) { exec(length); }
          |function objectBeside(...{ length }) { const c = 'ls'; setTimeout(() => exec(c)); }
          |function run() {
          |  held([source()]); read([source()]); beside([source()]);
          |  list('a', source()); listRead(source()); listBeside(source());
          |  object(source()); objectRead(source()); objectBeside(source());
          |}
          |""".stripMargin)

      "follow an element with a default" in {
          linesReached(cpg) should contain.allOf(2, 3)
      }

      "follow a rest pattern" in {
          linesReached(cpg) should contain.allOf(5, 6, 8, 9)
      }

      "not reach a constant beside them" in {
          linesReached(cpg) should contain noneOf (4, 7, 10)
      }
  }

  "a signature without a body" should {
      val cpg = code(
        """
          |declare function declared(...names: string[]): void;
          |declare function plain(first: string, { second }: any, [third]: any): void;
          |function over(value: string): void;
          |function over(value: any) {}
          |exec(names, first, second, third, value);
          |""".stripMargin,
        "signatures.ts"
      )

      "not put its parameters into the scope around it" in {
          cpg.call.nameExact("exec").argument.isIdentifier.refsTo.collectAll[
            io.shiftleft.codepropertygraph.generated.nodes.MethodParameterIn
          ].map(p => (p.name, p.method.name)).l shouldBe List(("this", ":program"))
      }
  }

  // what tsc writes for a module: a use of `this`, and calls of an exported function through
  // `exports`, here from inside that function
  "an arrow function that refers to itself" should {
      "be analysed" in {
          val cpg = code("""
              |var __importDefault = (this && this.__importDefault) || function (mod) { return mod; };
              |const strip = (text) => {
              |  const next = text.replace('..', '');
              |  return next === text ? text : (0, exports.strip)(next);
              |};
              |exports.strip = strip;
              |function run(input) { sink((0, exports.strip)(input)); }
              |""".stripMargin)
          // The reference that type recovery adds to the call in atom, before the data flow is
          // computed
          val strip = cpg.method.nameExact("strip").head
          val inner = strip.ast.isCall.codeExact("(0, exports.strip)(next)").head
          val diff  = new BatchedUpdate.DiffGraphBuilder
          val ref   = NewMethodRef().code("strip").methodFullName(strip.fullName).argumentIndex(2)
          diff.addNode(ref)
          diff.addEdge(ref, strip, EdgeTypes.REF)
          diff.addEdge(inner, ref, EdgeTypes.AST)
          diff.addEdge(inner, ref, EdgeTypes.ARGUMENT)
          diff.addEdge(strip, ref, EdgeTypes.CONTAINS)
          BatchedUpdate.applyDiff(cpg.graph, diff)
          new ReachingDefPass(cpg)(using context.semantics).createAndApply()
          val source = cpg.method.nameExact("run").parameter.nameExact("input")
          cpg.call.nameExact("sink").argument(1).reachableBy(source).dedup.size shouldBe 1
      }
  }
end ClosureDataflowTests
