/*
 * Copyright 2014 CloudBees, Inc.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */
package org.jenkinsci.plugins.scriptsecurity.sandbox.groovy;

import groovy.lang.Closure;
import groovy.lang.GroovyRuntimeException;
import groovy.lang.MetaMethod;
import groovy.lang.MissingMethodException;
import groovy.lang.MissingPropertyException;
import groovy.lang.Script;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.apache.commons.lang3.StringUtils;
import org.apache.groovy.sql.extensions.SqlExtensions;
import org.codehaus.groovy.runtime.DefaultGroovyMethods;
import org.codehaus.groovy.runtime.DefaultGroovyStaticMethods;
import org.codehaus.groovy.runtime.EncodingGroovyMethods;
import org.codehaus.groovy.runtime.IOGroovyMethods;
import org.codehaus.groovy.runtime.InvokerHelper;
import org.codehaus.groovy.runtime.ProcessGroovyMethods;
import org.codehaus.groovy.runtime.ResourceGroovyMethods;
import org.codehaus.groovy.runtime.StringGroovyMethods;
import org.codehaus.groovy.runtime.metaclass.ClosureMetaMethod;
import org.codehaus.groovy.runtime.typehandling.NumberMathModificationInfo;
import org.codehaus.groovy.tools.DgmConverter;
import org.jenkinsci.plugins.scriptsecurity.sandbox.Whitelist;
import org.jenkinsci.plugins.scriptsecurity.sandbox.whitelists.EnumeratingWhitelist;
import org.jenkinsci.plugins.scriptsecurity.sandbox.whitelists.StaticWhitelist;
import org.kohsuke.groovy.sandbox.GroovyInterceptor;

@SuppressWarnings("rawtypes")
public final class SandboxInterceptor extends GroovyInterceptor {

    private static final Logger LOG = Logger.getLogger(SandboxInterceptor.class.getName());

    static {
        Groovy6OperatorSupport.install();
    }

    private static Runnable wrap(final Runnable runnable) {
        List<GroovyInterceptor> interceptors = getApplicableInterceptors();
        if (interceptors.isEmpty()) {
            return runnable;
        }
        GroovyInterceptor interceptor = interceptors.get(0);

        return () -> {
            try {
                AsyncCallbackWrapper.runIntercepted(interceptor, () -> {
                    runnable.run();
                    return null;
                });
            } catch (RuntimeException | Error e) {
                throw e;
            } catch (Throwable e) {
                throw new IllegalStateException(e);
            }
        };
    }

    @SuppressWarnings("unchecked")
    private static <V> Callable<V> wrap(final Callable<V> callable) {
        List<GroovyInterceptor> interceptors = getApplicableInterceptors();
        if (interceptors.isEmpty()) {
            return callable;
        }
        GroovyInterceptor interceptor = interceptors.get(0);

        return () -> {
            try {
                return (V) AsyncCallbackWrapper.runIntercepted(interceptor, callable::call);
            } catch (RuntimeException | Error e) {
                throw e;
            } catch (Exception e) {
                throw e;
            } catch (Throwable e) {
                throw new ExecutionException(e);
            }
        };
    }

    private final Whitelist whitelist;

    private final List<Class<?>> extensions;

    public SandboxInterceptor(final Whitelist whitelist) {
        this(whitelist, DGM_CLASSES);
    }

    public SandboxInterceptor(final Whitelist whitelist, final List<Class<?>> extensions) {
        this.whitelist = whitelist;
        this.extensions = Stream.concat(DGM_CLASSES.stream(), extensions.stream()).toList();
    }

    /**
     * should be synchronized with {@link DgmConverter}
     */
    private static final List<Class<?>> DGM_CLASSES = List.of(
            DefaultGroovyStaticMethods.class,
            DefaultGroovyMethods.class,
            StringGroovyMethods.class,
            EncodingGroovyMethods.class,
            ProcessGroovyMethods.class,
            IOGroovyMethods.class,
            ResourceGroovyMethods.class,
            EncodingGroovyMethods.class,
            SqlExtensions.class);

    /**
     * @see NumberMathModificationInfo
     */
    private static final Set<String> NUMBER_MATH_NAMES = Set.of(
            "plus", "minus", "multiply", "div", "compareTo", "or", "and", "xor", "intdiv", "mod", "leftShift",
            "rightShift", "rightShiftUnsigned");

    @Override
    public Object onMethodCall(
            final GroovyInterceptor.Invoker invoker,
            final Object receiver,
            final String method,
            final Object... args)
            throws Throwable {

        if (receiver instanceof Executor) {
            if ("execute".equals(method) && args.length > 0) {
                if (args[0] instanceof Runnable runnable) {
                    args[0] = wrap(runnable);
                } else if (args[0] instanceof Callable<?> callable) {
                    args[0] = wrap(callable);
                }
            }
        }

        if (receiver instanceof ExecutorService) {
            if ("submit".equals(method) && args.length > 0) {
                if (args[0] instanceof Runnable runnable) {
                    args[0] = wrap(runnable);
                } else if (args[0] instanceof Callable<?> callable) {
                    args[0] = wrap(callable);
                }
            }
            if ("invokeAll".equals(method) && args.length > 0 && args[0] instanceof Collection) {
                @SuppressWarnings("unchecked")
                Collection<Callable<?>> callables = (Collection<Callable<?>>) args[0];
                args[0] = callables.stream().map(SandboxInterceptor::wrap).collect(Collectors.toList());
            }
        }

        Method m = GroovyCallSiteSelector.method(receiver, method, args);
        if (m != null && AsyncCallbackWrapper.isAsyncReceiver(receiver)) {
            AsyncCallbackWrapper.wrap(m, args);
        }
        if (m == null) {
            if (receiver instanceof Number && NUMBER_MATH_NAMES.contains(method)) {
                // Synthetic methods like Integer.plus(Integer).
                return super.onMethodCall(invoker, receiver, method, args);
            }

            // look for GDK methods
            Object[] selfArgs = new Object[args.length + 1];
            selfArgs[0] = receiver;
            System.arraycopy(args, 0, selfArgs, 1, args.length);
            Method foundDgmMethod = null;

            for (Class<?> dgmClass : extensions) {
                Method dgmMethod = GroovyCallSiteSelector.staticMethod(dgmClass, method, selfArgs);
                if (dgmMethod != null) {
                    if (whitelist.permitsStaticMethod(dgmMethod, selfArgs)) {
                        return super.onMethodCall(invoker, receiver, method, args);
                    } else if (foundDgmMethod == null) {
                        foundDgmMethod = dgmMethod;
                    }
                }
            }

            // Some methods are found by GroovyCallSiteSelector in both DefaultGroovyMethods and StringGroovyMethods, so
            // we're iterating over the whole list before we decide to fail out on the first failure we found.
            if (foundDgmMethod != null) {
                throw StaticWhitelist.rejectStaticMethod(foundDgmMethod);
            }

            // allow calling Closure elements of Maps as methods
            if (receiver instanceof Map) {
                Object element = onMethodCall(invoker, receiver, "get", method);
                if (element instanceof Closure) {
                    return onMethodCall(invoker, element, "call", args);
                }
            }

            // Allow calling closure variables from a script binding as methods
            if (receiver instanceof Script script) {
                if (script.getBinding().hasVariable(method)) {
                    Object var = script.getBinding().getVariable(method);
                    if (!InvokerHelper.getMetaClass(var).respondsTo(var, "call", args).isEmpty()) {
                        return onMethodCall(invoker, var, "call", args);
                    }
                }
            }

            // if no matching method, look for catchAll "invokeMethod"
            try {
                receiver.getClass().getMethod("invokeMethod", String.class, Object.class);
                return onMethodCall(invoker, receiver, "invokeMethod", method, args);
            } catch (NoSuchMethodException e) {
                // fall through
            }

            MetaMethod metaMethod = findMetaMethod(receiver, method, args);
            if (metaMethod instanceof ClosureMetaMethod) {
                return super.onMethodCall(invoker, receiver, method, args);
            }

            // no such method exists
            throw new MissingMethodException(method, receiver.getClass(), args);
        } else if (StaticWhitelist.isPermanentlyBlacklistedMethod(m)) {
            throw StaticWhitelist.rejectMethod(m);
        } else if (whitelist.permitsMethod(m, receiver, args)) {
            return super.onMethodCall(invoker, receiver, method, args);
        } else if (method.equals("invokeMethod")
                && args.length == 2
                && args[0] instanceof String
                && args[1] instanceof Object[]) {

            throw StaticWhitelist.rejectMethod(m,
                    EnumeratingWhitelist.getName(receiver.getClass()) + " " + args[0]
                    + printArgumentTypes((Object[]) args[1]));
        } else {
            throw StaticWhitelist.rejectMethod(m);
        }
    }

    @Override
    public Object onNewInstance(
            final GroovyInterceptor.Invoker invoker,
            final Class receiver,
            final Object... args) throws Throwable {

        if (Thread.class.isAssignableFrom(receiver)) {
            if (args.length > 0 && args[0] instanceof Runnable runnable) {
                args[0] = wrap(runnable);
            }
        }

        Constructor<?> c = GroovyCallSiteSelector.constructor(receiver, args);
        if (c == null) {
            throw new SecurityException("No such constructor found: new "
                    + EnumeratingWhitelist.getName(receiver) + printArgumentTypes(args));
        } else if (StaticWhitelist.isPermanentlyBlacklistedConstructor(c)) {
            throw StaticWhitelist.rejectNew(c);
        } else if (whitelist.permitsConstructor(c, args)) {
            return super.onNewInstance(invoker, receiver, args);
        } else {
            throw StaticWhitelist.rejectNew(c);
        }
    }

    @Override
    public Object onStaticCall(
            final GroovyInterceptor.Invoker invoker,
            final Class receiver,
            final String method,
            final Object... args) throws Throwable {

        Method m = GroovyCallSiteSelector.staticMethod(receiver, method, args);
        if (m != null && AsyncCallbackWrapper.isAsyncStaticReceiver(receiver)) {
            AsyncCallbackWrapper.wrap(m, args);
        }
        if (m == null) {
            // TODO consider DefaultGroovyStaticMethods
            throw new SecurityException(
                    "No such static method found: staticMethod "
                    + EnumeratingWhitelist.getName(receiver) + " " + method + printArgumentTypes(args));
        } else if (whitelist.isAllowedGetEnvSystemMethod(m, args)) {
            return super.onStaticCall(invoker, receiver, method, args);
        } else if (StaticWhitelist.isPermanentlyBlacklistedStaticMethod(m)) {
            throw StaticWhitelist.rejectStaticMethod(m);
        } else if (whitelist.permitsStaticMethod(m, args)) {
            return super.onStaticCall(invoker, receiver, method, args);
        } else {
            throw StaticWhitelist.rejectStaticMethod(m);
        }
    }

    @Override
    public Object onSetProperty(
            final GroovyInterceptor.Invoker invoker,
            final Object receiver,
            final String property,
            final Object value) throws Throwable {

        if (receiver instanceof Script && !property.equals("binding") && !property.equals("metaClass")) {
            return super.onSetProperty(invoker, receiver, property, value);
        }

        Rejector rejector = null; // avoid creating exception objects unless and until thrown
        // https://github.com/kohsuke/groovy-sandbox/issues/7 need to explicitly check for getters and setters:
        Object[] valueArg = new Object[] { value };
        String setter = "set" + StringUtils.capitalize(property);
        Method setterMethod = GroovyCallSiteSelector.method(receiver, setter, valueArg);
        if (setterMethod != null) {
            if (whitelist.permitsMethod(setterMethod, receiver, valueArg)) {
                return super.onSetProperty(invoker, receiver, property, value);
            } else if (rejector == null) {
                rejector = new Rejector() {

                    @Override
                    public SecurityException reject() {
                        return StaticWhitelist.rejectMethod(setterMethod);
                    }
                };
            }
        }

        Field instanceField = GroovyCallSiteSelector.field(receiver, property);
        if (instanceField != null) {
            if (whitelist.permitsFieldSet(instanceField, receiver, value)) {
                return super.onSetProperty(invoker, receiver, property, value);
            } else if (rejector == null) {
                rejector = new Rejector() {

                    @Override
                    public SecurityException reject() {
                        return StaticWhitelist.rejectField(instanceField);
                    }
                };
            }
        }
        if (receiver instanceof Class clazz) {
            final Method staticSetterMethod = GroovyCallSiteSelector.staticMethod(clazz, setter, valueArg);
            if (staticSetterMethod != null) {
                if (whitelist.permitsStaticMethod(staticSetterMethod, valueArg)) {
                    return super.onSetProperty(invoker, receiver, property, value);
                } else if (rejector == null) {
                    rejector = new Rejector() {

                        @Override
                        public SecurityException reject() {
                            return StaticWhitelist.rejectStaticMethod(staticSetterMethod);
                        }
                    };
                }
            }
            final Field staticField = GroovyCallSiteSelector.staticField(clazz, property);
            if (staticField != null) {
                if (whitelist.permitsStaticFieldSet(staticField, value)) {
                    return super.onSetProperty(invoker, receiver, property, value);
                }
                if (rejector == null) {
                    rejector = new Rejector() {

                        @Override
                        public SecurityException reject() {
                            return StaticWhitelist.rejectStaticField(staticField);
                        }
                    };
                }
            }
        }

        // If the propery was not found use the regular Groovy exception instead the one from sandbox
        if (rejector != null) {
            throw rejector.reject();
        }
        throw new MissingPropertyException(property, receiver.getClass());
    }

    @Override
    public Object onGetProperty(
            final GroovyInterceptor.Invoker invoker,
            final Object receiver,
            final String property) throws Throwable {

        MissingPropertyException mpe = null;
        // SimpleTemplateEngine "out" variable, and anything else added in a binding
        if (receiver instanceof Script script) {
            try {
                script.getBinding().getVariable(property); // do not let it go to Script.super.getProperty
                return super.onGetProperty(invoker, receiver, property);
            } catch (MissingPropertyException x) {
                mpe = x; // throw only if we are not whitelisted
            }
        }
        if (property.equals("length") && receiver.getClass().isArray()) {
            return super.onGetProperty(invoker, receiver, property);
        }

        Rejector rejector = null;
        Object[] noArgs = new Object[] {};
        String getter = "get" + StringUtils.capitalize(property);
        Method getterMethod = GroovyCallSiteSelector.method(receiver, getter, noArgs);
        if (getterMethod != null) {
            if (whitelist.permitsMethod(getterMethod, receiver, noArgs)) {
                return super.onGetProperty(invoker, receiver, property);
            }
            if (rejector == null) {
                rejector = new Rejector() {

                    @Override
                    public SecurityException reject() {
                        return StaticWhitelist.rejectMethod(getterMethod);
                    }
                };
            }
        }

        String booleanGetter = "is" + StringUtils.capitalize(property);

        Method booleanGetterMethod = GroovyCallSiteSelector.method(receiver, booleanGetter, noArgs);
        if (booleanGetterMethod != null && booleanGetterMethod.getReturnType() == boolean.class) {
            if (whitelist.permitsMethod(booleanGetterMethod, receiver, noArgs)) {
                return super.onGetProperty(invoker, receiver, property);
            }
            if (rejector == null) {
                rejector = new Rejector() {

                    @Override
                    public SecurityException reject() {
                        return StaticWhitelist.rejectMethod(booleanGetterMethod);
                    }
                };
            }
        }

        // look for GDK methods
        Object[] selfArgs = new Object[] { receiver };
        for (Class<?> dgmClass : extensions) {
            final Method dgmGetterMethod = GroovyCallSiteSelector.staticMethod(dgmClass, getter, selfArgs);
            if (dgmGetterMethod != null) {
                if (whitelist.permitsStaticMethod(dgmGetterMethod, selfArgs)) {
                    return super.onGetProperty(invoker, receiver, property);
                } else if (rejector == null) {
                    rejector = new Rejector() {

                        @Override
                        public SecurityException reject() {
                            return StaticWhitelist.rejectStaticMethod(dgmGetterMethod);
                        }
                    };
                }
            }
            Method dgmBooleanGetterMethod = GroovyCallSiteSelector.staticMethod(dgmClass, booleanGetter, selfArgs);
            if (dgmBooleanGetterMethod != null && dgmBooleanGetterMethod.getReturnType() == boolean.class) {
                if (whitelist.permitsStaticMethod(dgmBooleanGetterMethod, selfArgs)) {
                    return super.onGetProperty(invoker, receiver, property);
                } else if (rejector == null) {
                    rejector = new Rejector() {

                        @Override
                        public SecurityException reject() {
                            return StaticWhitelist.rejectStaticMethod(dgmBooleanGetterMethod);
                        }
                    };
                }
            }
        }

        Field instanceField = GroovyCallSiteSelector.field(receiver, property);
        if (instanceField != null) {
            if (whitelist.permitsFieldGet(instanceField, receiver)) {
                return super.onGetProperty(invoker, receiver, property);
            }
            if (rejector == null) {
                rejector = new Rejector() {

                    @Override
                    public SecurityException reject() {
                        return StaticWhitelist.rejectField(instanceField);
                    }
                };
            }
        }

        MetaMethod metaMethod = findMetaMethod(receiver, getter, noArgs);
        if (metaMethod instanceof ClosureMetaMethod) {
            return super.onGetProperty(invoker, receiver, property);
        }

        // TODO similar metaclass handling for isXXX, static methods (if possible?), setters
        if (receiver instanceof Class clazz) {
            final Method staticGetterMethod = GroovyCallSiteSelector.staticMethod(clazz, getter, noArgs);
            if (staticGetterMethod != null) {
                if (whitelist.permitsStaticMethod(staticGetterMethod, noArgs)) {
                    return super.onGetProperty(invoker, receiver, property);
                } else if (rejector == null) {
                    rejector = new Rejector() {

                        @Override
                        public SecurityException reject() {
                            return StaticWhitelist.rejectStaticMethod(staticGetterMethod);
                        }
                    };
                }
            }

            Method staticBooleanGetterMethod = GroovyCallSiteSelector.staticMethod(clazz, booleanGetter, noArgs);
            if (staticBooleanGetterMethod != null && staticBooleanGetterMethod.getReturnType() == boolean.class) {
                if (whitelist.permitsStaticMethod(staticBooleanGetterMethod, noArgs)) {
                    return super.onGetProperty(invoker, receiver, property);
                }
                if (rejector == null) {
                    rejector = new Rejector() {

                        @Override
                        public SecurityException reject() {
                            return StaticWhitelist.rejectStaticMethod(staticBooleanGetterMethod);
                        }
                    };
                }
            }
            Field staticField = GroovyCallSiteSelector.staticField(clazz, property);
            if (staticField != null) {
                if (whitelist.permitsStaticFieldGet(staticField)) {
                    return super.onGetProperty(invoker, receiver, property);
                }
                if (rejector == null) {
                    rejector = new Rejector() {

                        @Override
                        public SecurityException reject() {
                            return StaticWhitelist.rejectStaticField(staticField);
                        }
                    };
                }
            }
        }

        // If the property was not found use the regular Groovy exception instead the one from sandbox
        if (rejector != null) {
            throw rejector.reject();
        }
        if (mpe != null) {
            throw mpe;
        }
        throw new MissingPropertyException(property, receiver.getClass());
    }

    @Override
    public Object onSuperCall(
            final GroovyInterceptor.Invoker invoker,
            final Class senderType,
            final Object receiver,
            final String method,
            final Object... args) throws Throwable {

        Method m = GroovyCallSiteSelector.method(receiver, method, args);
        if (m == null) {
            throw new SecurityException("No such method found: super.method " + EnumeratingWhitelist.
                    getName(receiver.getClass()) + " " + method + printArgumentTypes(args));
        }
        if (whitelist.permitsMethod(m, receiver, args)) {
            return super.onSuperCall(invoker, senderType, receiver, method, args);
        }
        throw StaticWhitelist.rejectMethod(m);
    }

    private static SecurityException unclassifiedField(final Object receiver, final String property) {
        return new SecurityException("No such field found: field "
                + EnumeratingWhitelist.getName(receiver.getClass()) + " " + property);
    }

    // TODO Java 8: @FunctionalInterface
    private interface Rejector {

        SecurityException reject();
    }

    @Override
    public Object onGetAttribute(
            final GroovyInterceptor.Invoker invoker,
            final Object receiver,
            final String attribute) throws Throwable {

        Field field = GroovyCallSiteSelector.field(receiver, attribute);
        if (field == null) {
            throw unclassifiedField(receiver, attribute);
        }
        if (whitelist.permitsFieldGet(field, receiver)) {
            return super.onGetAttribute(invoker, receiver, attribute);
        }
        throw StaticWhitelist.rejectField(field);
    }

    @Override
    public Object onSetAttribute(
            final GroovyInterceptor.Invoker invoker,
            final Object receiver,
            final String attribute,
            final Object value) throws Throwable {

        Field field = GroovyCallSiteSelector.field(receiver, attribute);
        if (field == null) {
            throw unclassifiedField(receiver, attribute);
        }
        if (whitelist.permitsFieldSet(field, receiver, value)) {
            return super.onSetAttribute(invoker, receiver, attribute, value);
        }
        throw StaticWhitelist.rejectField(field);
    }

    @Override
    public Object onGetArray(
            final GroovyInterceptor.Invoker invoker,
            final Object receiver,
            final Object index) throws Throwable {

        if (receiver.getClass().isArray() && index instanceof Integer) {
            return super.onGetArray(invoker, receiver, index);
        }

        Object[] args = new Object[] { index };
        Method method = GroovyCallSiteSelector.method(receiver, "getAt", args);
        if (method != null) {
            if (whitelist.permitsMethod(method, receiver, args)) {
                return super.onGetArray(invoker, receiver, index);
            }
            throw StaticWhitelist.rejectMethod(method);
        }
        args = new Object[] { receiver, index };
        for (Class<?> dgm : extensions) {
            method = GroovyCallSiteSelector.staticMethod(dgm, "getAt", args);
            if (method != null) {
                if (whitelist.permitsStaticMethod(method, args)) {
                    return super.onGetArray(invoker, receiver, index);
                }
                throw StaticWhitelist.rejectStaticMethod(method);
            }
        }
        throw new SecurityException("No such getAt method found: method "
                + EnumeratingWhitelist.getName(receiver) + "[" + EnumeratingWhitelist.getName(index) + "]");
    }

    @Override
    public Object onSetArray(
            final GroovyInterceptor.Invoker invoker,
            final Object receiver,
            final Object index,
            final Object value) throws Throwable {

        if (receiver.getClass().isArray() && index instanceof Integer) {
            return super.onSetArray(invoker, receiver, index, value);
        }

        Object[] args = new Object[] { index, value };
        Method method = GroovyCallSiteSelector.method(receiver, "putAt", args);
        if (method != null) {
            if (whitelist.permitsMethod(method, receiver, args)) {
                return super.onSetArray(invoker, receiver, index, value);
            }
            throw StaticWhitelist.rejectMethod(method);
        }
        args = new Object[] { receiver, index, value };
        for (Class<?> dgm : extensions) {
            method = GroovyCallSiteSelector.staticMethod(dgm, "putAt", args);
            if (method != null) {
                if (whitelist.permitsStaticMethod(method, args)) {
                    return super.onSetArray(invoker, receiver, index, value);
                }
                throw StaticWhitelist.rejectStaticMethod(method);
            }
        }
        throw new SecurityException("No such putAt method found: putAt method "
                + EnumeratingWhitelist.getName(receiver)
                + "[" + EnumeratingWhitelist.getName(index) + "]=" + EnumeratingWhitelist.getName(value));
    }

    private static String printArgumentTypes(final Object[] args) {
        StringBuilder b = new StringBuilder();
        for (Object arg : args) {
            b.append(' ');
            b.append(EnumeratingWhitelist.getName(arg));
        }
        return b.toString();
    }

    private static MetaMethod findMetaMethod(final Object receiver, final String method, final Object[] args) {
        Class<?>[] types = new Class[args.length];
        for (int i = 0; i < types.length; i++) {
            Object arg = args[i];
            types[i] = arg == null ? /* is this right? */ void.class : arg.getClass();
        }
        try {
            return DefaultGroovyMethods.getMetaClass(receiver).pickMethod(method, types);
        } catch (GroovyRuntimeException x) { // ambiguous call, supposedly
            LOG.log(Level.FINE,
                    "could not find metamethod for " + receiver.getClass() + "." + method + Arrays.toString(types), x);
            return null;
        }
    }
}
