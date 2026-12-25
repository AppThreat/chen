package io.appthreat.jssrc2cpg.types

import better.files.File
import io.appthreat.jssrc2cpg.JsSrc2Cpg
import io.appthreat.jssrc2cpg.passes.AbstractPassTest
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.semanticcpg.language.*

/** A type keeps the name of the package it comes from where it is read from another file, passed on
  * by a barrel or named by a type alias, and a call on nothing takes no name from a class or an
  * interface of its file.
  */
class ImportedTypeNamesTests extends AbstractPassTest:

  private def writePackage(dir: File, name: String, typings: String): Unit =
    val packageDir = name.split('/').foldLeft(dir / "node_modules")(_ / _)
    packageDir.createDirectories()
    (packageDir / "package.json").write(s"""{"name":"$name","types":"index.d.ts"}""")
    (packageDir / "index.d.ts").write(typings)

  private val Typings = Map(
    "lru-cache" ->
        "export declare class LRUCache<K, V> { constructor(o?: any); set(k: K, v: V): this; }",
    "@angular/core" -> "export declare function inject<T>(token: new () => T): T;",
    "@angular/forms" ->
        """export declare class FormGroup { constructor(c?: any); setValue(v: any): void; }
          |export declare class FormControl<T = any> { setValue(v: T): void; }
          |export type UntypedFormControl = FormControl<any>;
          |export interface UntypedFormControlCtor { new (v?: any): UntypedFormControl; }
          |export declare const UntypedFormControl: UntypedFormControlCtor;
          |""".stripMargin,
    "@angular/material/dialog" -> "export declare class MatDialog { open(c: any): void; }"
  )

  private val Factory =
      """import { LRUCache } from 'lru-cache';
        |export type Cache = LRUCache<string, string>;
        |export type CacheAgain = Cache;
        |export function makeCache(): LRUCache<string, string> { return new LRUCache(); }
        |export const arrowCache = (): Cache => new LRUCache<string, string>();
        |export function useCache(): Cache { return arrowCache(); }
        |""".stripMargin

  private val Store =
      """export class Store { put(k: string): void {} }
        |export type StoreAlias = Store;
        |export function makeStore(): Store { return new Store(); }
        |""".stripMargin

  private val Barrel =
      """export { LRUCache as Lru } from 'lru-cache';
        |export * from './factory';
        |export { Store } from './store';
        |""".stripMargin

  private val Sources = Map(
    "lib/factory.ts" -> Factory,
    "lib/store.ts"   -> Store,
    "lib/barrel.ts"  -> Barrel,
    "lib/ring/a.ts"  -> "export * from './b';\nexport { LRUCache } from 'lru-cache';\n",
    "lib/ring/b.ts"  -> "export * from './a';\n",
    "ring.ts" ->
        """import { LRUCache, Missing } from './lib/ring/b';
          |export function ring(found: LRUCache<string, string>, missing: Missing) {
          |  found.set('a', 'b');
          |  missing.absent('a');
          |}
          |""".stripMargin,
    "members.ts" ->
        """import { makeCache, arrowCache } from './lib/factory';
          |import { makeStore } from './lib/store';
          |import type { Cache } from './lib/factory';
          |export class Members {
          |  private readonly fromFactory = makeCache();
          |  private readonly fromArrow = arrowCache();
          |  private readonly store = makeStore();
          |  private lazy?: Cache;
          |  run(q: string) {
          |    this.fromFactory.set(q, q);
          |    this.fromArrow.set(q, q);
          |    this.lazy?.set(q, q);
          |    this.store.put(q);
          |  }
          |}
          |""".stripMargin,
    "locals.ts" ->
        """import { makeCache, useCache } from './lib/factory';
          |import type { CacheAgain } from './lib/factory';
          |import { makeStore, StoreAlias } from './lib/store';
          |const shared = makeCache();
          |export function run(q: string, again: CacheAgain, mine: StoreAlias) {
          |  const local = makeCache();
          |  const hook = useCache();
          |  const store = makeStore();
          |  local.set(q, q);
          |  shared.set(q, q);
          |  hook.set(q, q);
          |  again.set(q, q);
          |  mine.put(q);
          |  store.put(q);
          |}
          |""".stripMargin,
    "barrelled.ts" ->
        """import { Lru, Cache, Store } from './lib/barrel';
          |export function run(q: string, renamed: Lru<string, string>, starred: Cache, own: Store) {
          |  renamed.set(q, q);
          |  starred.set(q, q);
          |  new Lru<string, string>().set(q, q);
          |  own.put(q);
          |}
          |""".stripMargin,
    "server.ts" ->
        """import { LRUCache } from 'lru-cache';
          |interface WithUser extends LRUCache<string, string> { user: string; }
          |export function guard(req: WithUser, next: () => void) { next(); }
          |class Task {
          |  done() {}
          |  run() { later(); this.done(); }
          |}
          |""".stripMargin,
    "form.ts" ->
        """import { inject } from '@angular/core';
          |import { UntypedFormControl, FormGroup } from '@angular/forms';
          |import { MatDialog } from '@angular/material/dialog';
          |import { Store } from './lib/store';
          |export class Form {
          |  control: UntypedFormControl = new UntypedFormControl('');
          |  inferred = new UntypedFormControl('');
          |  group = new FormGroup({});
          |  own = new Store();
          |  private dialog = inject(MatDialog);
          |  go(v: string) {
          |    this.control.setValue(v);
          |    this.inferred.setValue(v);
          |    this.group.setValue(v);
          |    this.own.put(v);
          |    this.dialog.open(v);
          |  }
          |}
          |""".stripMargin
  )

  private def project(f: Cpg => Unit): Unit =
      File.usingTemporaryDirectory("jssrc2cpgTypeNames") { dir =>
          File.usingTemporaryDirectory("jssrc2cpgTypeNamesOut") { outDir =>
            Typings.foreach((name, typings) => writePackage(dir, name, typings))
            Sources.foreach { (name, code) =>
              val file = dir / name
              file.parent.createDirectories()
              file.write(code)
            }
            (dir / "tsconfig.json").write(
              """{"compilerOptions":{"strict":true,"module":"ESNext","moduleResolution":"Bundler",
                |"experimentalDecorators":true}}""".stripMargin
            )
            val config = fixtureConfig(tsTypes = true).withInputPath(dir.toString)
                .withOutputPath((outDir / "cpg.bin").toString)
            val cpg = new JsSrc2Cpg().createCpgWithAllOverlays(config).get
            try f(cpg)
            finally cpg.close()
          }
      }

  private def callees(cpg: Cpg, file: String, name: String): List[String] =
      cpg.call.nameExact(name).filter(_.method.filename == file)
          .sortBy(c => (c.lineNumber.map(_.intValue), c.columnNumber.map(_.intValue)))
          .map(_.methodFullName).l

  private def memberType(cpg: Cpg, name: String): List[String] =
      cpg.member.nameExact(name).typeFullName.l

  private val Set = "lru-cache:LRUCache:set"
  private val Put = "lib/store.ts::program:Store:put"

  "a type read from another file" should {

      "be named as the package's, on members typed by what a project factory returns" in project {
          cpg =>
            memberType(cpg, "fromFactory") shouldBe List("lru-cache:LRUCache")
            memberType(cpg, "fromArrow") shouldBe List("lru-cache:LRUCache")
            memberType(cpg, "lazy") shouldBe List("lru-cache:LRUCache")
            callees(cpg, "members.ts", "set") shouldBe List(Set, Set, Set)
            // a class of the project is not a package's
            callees(cpg, "members.ts", "put") shouldBe List(Put)
      }

      "be named as the package's on locals, module variables and aliased parameters" in project {
          cpg =>
              callees(cpg, "locals.ts", "set") shouldBe List(Set, Set, Set, Set)
          // the second is the local of a project factory
          callees(cpg, "locals.ts", "put").last shouldBe Put
      }

      "be named as the package's where a barrel passes it on" in project { cpg =>
        callees(cpg, "barrelled.ts", "set") shouldBe List(Set, Set, Set)
        // a class of the project that is passed on is not a package's
        callees(cpg, "barrelled.ts", "put").filter(_.startsWith("lru-cache")) shouldBe empty
      }

      "declare no class of the project for the target of a type alias" in project { cpg =>
        cpg.typeDecl.isExternal(false).nameExact("LRUCache").l shouldBe empty
        cpg.typeDecl.nameExact("Cache").aliasTypeFullName.l shouldBe List("LRUCache")
        cpg.typeDecl.isExternal(false).nameExact("Store").aliasTypeFullName.l shouldBe
            List("lib/store.ts::program:StoreAlias")
      }
  }

  "barrels that export each other" should {

      "end, and still pass on the package's type" in project { cpg =>
        callees(cpg, "ring.ts", "set") shouldBe List("lru-cache:LRUCache:set")
        (callees(cpg, "ring.ts", "absent").head should not).include("lru-cache")
      }
  }

  "a call on nothing" should {

      "take no name from an interface or a class of its file" in project { cpg =>
        callees(cpg, "server.ts", "next") shouldBe List("server.ts::program:next")
        callees(cpg, "server.ts", "later") shouldBe List("server.ts::program:later")
        // a call on `this` is a call of the class
        callees(cpg, "server.ts", "done") shouldBe List("server.ts::program:Task:done")
      }
  }

  "a field initialised with a constructor" should {

      "have the declared type, else the type of the instance" in project { cpg =>
        memberType(cpg, "control") shouldBe List("@angular/forms:UntypedFormControl")
        memberType(cpg, "group") shouldBe List("@angular/forms:FormGroup")
        memberType(cpg, "inferred").head should startWith("@angular/forms:")
        (memberType(cpg, "inferred").head should not).endWith("Ctor")
        memberType(cpg, "own") shouldBe List("lib/store.ts::program:Store")
      }

      "keep the subpath of a package it is imported from" in project { cpg =>
          callees(cpg, "form.ts", "open") shouldBe List("@angular/material/dialog:MatDialog:open")
      }
  }
end ImportedTypeNamesTests
