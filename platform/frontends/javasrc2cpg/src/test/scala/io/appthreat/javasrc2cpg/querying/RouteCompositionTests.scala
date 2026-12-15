package io.appthreat.javasrc2cpg.querying

import io.appthreat.javasrc2cpg.testfixtures.JavaSrcCode2CpgFixture
import io.appthreat.x2cpg.passes.taggers.{ChennaiTagsPass, EasyTagsPass}
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.semanticcpg.language.*

/** The route a handler actually serves, recorded as a `route-path` tag on the handler method. */
class RouteCompositionTests extends JavaSrcCode2CpgFixture:

  private def tagged(cpg: Cpg): Cpg =
    new EasyTagsPass(cpg).createAndApply()
    new ChennaiTagsPass(cpg).createAndApply()
    cpg

  private def routesOf(cpg: Cpg, method: String): List[String] =
      cpg.method.name(method).tag.nameExact("route-path").value.l.sorted

  private def verbsOf(cpg: Cpg, method: String): List[String] =
      cpg.method.name(method).tag.nameExact("http-method").value.l.sorted

  /** Routes tagged on the method node declared by `owner`: an override is the method that runs, so
    * its node carries the route, and the base's node carries only the routes it serves itself.
    */
  private def routesOfOwner(cpg: Cpg, method: String, owner: String): List[String] =
      cpg.method
          .name(method)
          .filter(m => m.typeDecl.exists(_.name == owner))
          .tag
          .nameExact("route-path")
          .value
          .l
          .distinct
          .sorted

  "a Spring controller with a class-level prefix" should {
      lazy val cpg = tagged(code(
        """
        |package com.example;
        |import org.springframework.web.bind.annotation.*;
        |@RestController
        |@RequestMapping("/api/v1")
        |public class UserController {
        |    @GetMapping("/users")
        |    public String list() { return ""; }
        |
        |    @PostMapping("users/{id}")
        |    public String create(@PathVariable String id) { return id; }
        |
        |    @DeleteMapping
        |    public String removeAll() { return ""; }
        |}
        |""".stripMargin,
        "UserController.java"
      ))

      "compose the prefix onto an absolute method path" in {
          routesOf(cpg, "list") shouldBe List("/api/v1/users")
      }

      "compose the prefix onto a relative method path" in {
          routesOf(cpg, "create") shouldBe List("/api/v1/users/{id}")
      }

      "use the prefix alone when the method declares no path" in {
          routesOf(cpg, "removeAll") shouldBe List("/api/v1")
      }

      "record the verb the mapping annotation names" in {
          verbsOf(cpg, "list") shouldBe List("GET")
          verbsOf(cpg, "create") shouldBe List("POST")
          verbsOf(cpg, "removeAll") shouldBe List("DELETE")
      }
  }

  "a Spring controller without a class-level prefix" should {
      lazy val cpg = tagged(code(
        """
        |package com.example;
        |import org.springframework.web.bind.annotation.*;
        |@RestController
        |public class PingController {
        |    @GetMapping("/ping")
        |    public String ping() { return "pong"; }
        |}
        |""".stripMargin,
        "PingController.java"
      ))

      "keep the method path as the route" in {
          routesOf(cpg, "ping") shouldBe List("/ping")
      }
  }

  "a mapping that declares several paths" should {
      lazy val cpg = tagged(code(
        """
        |package com.example;
        |import org.springframework.web.bind.annotation.*;
        |@RestController
        |@RequestMapping({"/api", "/v2"})
        |public class MultiController {
        |    @GetMapping({"/a", "/b"})
        |    public String many() { return ""; }
        |}
        |""".stripMargin,
        "MultiController.java"
      ))

      "record every combination that exists at runtime" in {
          routesOf(cpg, "many") shouldBe List("/api/a", "/api/b", "/v2/a", "/v2/b")
      }
  }

  "a @RequestMapping with no verb" should {
      lazy val cpg = tagged(code(
        """
        |package com.example;
        |import org.springframework.web.bind.annotation.*;
        |@RestController
        |public class AnyVerbController {
        |    @RequestMapping("/any")
        |    public String any() { return ""; }
        |}
        |""".stripMargin,
        "AnyVerbController.java"
      ))

      "record the route but claim no verb" in {
          routesOf(cpg, "any") shouldBe List("/any")
          verbsOf(cpg, "any") shouldBe empty
      }
  }

  "a JAX-RS resource with a class-level @Path" should {
      lazy val cpg = tagged(code(
        """
        |package com.example;
        |import jakarta.ws.rs.GET;
        |import jakarta.ws.rs.Path;
        |import jakarta.ws.rs.QueryParam;
        |@Path("/orders")
        |public class OrderResource {
        |    @GET
        |    @Path("/{id}")
        |    public String get(@QueryParam("id") String id) { return id; }
        |}
        |""".stripMargin,
        "OrderResource.java"
      ))

      "compose the resource path onto the method path" in {
          routesOf(cpg, "get") shouldBe List("/orders/{id}")
      }

      "record the verb annotation" in {
          verbsOf(cpg, "get") shouldBe List("GET")
      }
  }

  // A mapped method on a base controller is a route of every bean that inherits it, through an
  // unannotated override or by inheritance alone, under the bean's own class prefix. An abstract
  // base is not a bean and serves nothing itself.
  "a Spring handler inherited from a base controller" should {
      lazy val cpg = tagged(code(
        """
        |package com.example;
        |import org.springframework.web.bind.annotation.*;
        |@RequestMapping("/api")
        |public abstract class BaseController {
        |    @GetMapping("/users")
        |    public String users() { return ""; }
        |    @GetMapping("/items")
        |    public String items() { return ""; }
        |}
        |@RestController
        |@RequestMapping("/v2")
        |public class UserController extends BaseController {
        |    @Override
        |    public String users() { return "v2"; }
        |}
        |""".stripMargin,
        "BaseController.java"
      ))

      "tag an unannotated override with the base mapping under the subclass prefix" in {
          routesOfOwner(cpg, "users", "UserController") shouldBe List("/v2/users")
          routesOfOwner(cpg, "users", "BaseController") shouldBe empty
      }

      "tag an inherited-only handler under the subclass prefix" in {
          routesOf(cpg, "items").distinct shouldBe List("/v2/items")
      }

      "record the verb on the override too" in {
          verbsOf(cpg, "users").distinct shouldBe List("GET")
      }
  }

  "a Spring subclass without a type-level mapping of its own" should {
      lazy val cpg = tagged(code(
        """
        |package com.example;
        |import org.springframework.web.bind.annotation.*;
        |@RequestMapping("/api")
        |public abstract class BaseController {
        |    @GetMapping("/users")
        |    public String users() { return ""; }
        |}
        |@RestController
        |public class UserController extends BaseController {}
        |""".stripMargin,
        "BaseController.java"
      ))

      "use the nearest type-level mapping in its lineage" in {
          routesOf(cpg, "users").distinct shouldBe List("/api/users")
      }
  }

  "a Spring override that carries a mapping of its own" should {
      lazy val cpg = tagged(code(
        """
        |package com.example;
        |import org.springframework.web.bind.annotation.*;
        |@RestController
        |@RequestMapping("/api")
        |public class BaseController {
        |    @GetMapping("/users")
        |    public String users() { return ""; }
        |}
        |@RestController
        |@RequestMapping("/v2")
        |public class UserController extends BaseController {
        |    @Override
        |    @GetMapping("/people")
        |    public String users() { return "v2"; }
        |}
        |""".stripMargin,
        "BaseController.java"
      ))

      "serve its own mapping instead of the base's" in {
          routesOfOwner(cpg, "users", "UserController") shouldBe List("/v2/people")
      }

      "leave the concrete base controller its own route" in {
          routesOfOwner(cpg, "users", "BaseController") shouldBe List("/api/users")
      }
  }

  "a Spring override of a generic handler" should {
      lazy val cpg = tagged(code(
        """
        |package com.example;
        |import org.springframework.web.bind.annotation.*;
        |@RequestMapping("/api")
        |public abstract class CrudController<T> {
        |    @PostMapping("/save")
        |    public String save(@RequestBody T body) { return ""; }
        |}
        |@RestController
        |@RequestMapping("/users")
        |public class UserCrud extends CrudController<String> {
        |    @Override
        |    public String save(@RequestBody String body) { return body; }
        |}
        |""".stripMargin,
        "CrudController.java"
      ))

      "match the override after erasure" in {
          routesOfOwner(cpg, "save", "UserCrud") shouldBe List("/users/save")
          routesOfOwner(cpg, "save", "CrudController") shouldBe empty
      }
  }

  "a Spring mapping declared on an interface" should {
      lazy val cpg = tagged(code(
        """
        |package com.example;
        |import org.springframework.web.bind.annotation.*;
        |@RequestMapping("/api")
        |public interface UsersApi {
        |    @GetMapping("/users/{id}")
        |    String user(@PathVariable("id") String id);
        |}
        |@RestController
        |public class UsersImpl implements UsersApi {
        |    public String user(String id) { return id; }
        |}
        |""".stripMargin,
        "UsersApi.java"
      ))

      "be served by the implementing controller" in {
          routesOfOwner(cpg, "user", "UsersImpl") shouldBe List("/api/users/{id}")
      }
  }

  "a stereotype-less subclass and a stereotype-less base" should {
      lazy val cpg = tagged(code(
        """
        |package com.example;
        |import org.springframework.web.bind.annotation.*;
        |@RequestMapping("/api")
        |public abstract class BaseController {
        |    @GetMapping("/users")
        |    public String users() { return ""; }
        |}
        |@RestController
        |@RequestMapping("/v2")
        |public class UserController extends BaseController {}
        |@RequestMapping("/internal")
        |public class HelperService extends BaseController {}
        |""".stripMargin,
        "BaseController.java"
      ))

      "make an inherited handler of the @RestController subclass response-writing" in {
          cpg.method.name("users").methodReturn.tag.nameExact("framework-output").l should not be empty
      }

      "not gain routes for the stereotype-less subclass" in {
          routesOf(cpg, "users").distinct shouldBe List("/v2/users")
      }
  }
end RouteCompositionTests
