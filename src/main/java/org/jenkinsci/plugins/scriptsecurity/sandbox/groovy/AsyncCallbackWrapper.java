/*
 * Copyright 2025 Tirasa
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
import java.lang.ref.Cleaner;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.Proxy;
import java.util.List;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorCompletionService;
import java.util.concurrent.ForkJoinTask;
import java.util.stream.BaseStream;
import java.util.stream.Collector;
import java.util.stream.Collectors;
import org.codehaus.groovy.runtime.typehandling.DefaultTypeTransformation;
import org.kohsuke.groovy.sandbox.GroovyInterceptor;

/**
 * Wraps callbacks which may be executed on threads not tracked by the sandbox.
 * <p>
 * The sandbox interceptor is tracked with an {@link InheritableThreadLocal}, so threads created by
 * the script are covered, but workers of a pre-existing pool are not. This class wraps the
 * callbacks passed to {@link CompletionStage}, parallel streams and stream factories, stream
 * collectors, {@link ForkJoinTask}, {@link ExecutorCompletionService}, {@link Thread.Builder} and
 * {@link Cleaner}, so that the interceptor is registered on the worker thread while the callback
 * runs.
 * </p>
 */
final class AsyncCallbackWrapper {

    private AsyncCallbackWrapper() {
    }

    /**
     * Checks whether the given receiver executes the supplied callbacks asynchronously.
     *
     * @param receiver the call receiver
     * @return {@code true} when the callbacks supplied to the receiver may run on another thread
     */
    static boolean isAsyncReceiver(final Object receiver) {
        if (receiver instanceof CompletionStage
                || receiver instanceof ExecutorCompletionService
                || receiver instanceof Thread.Builder
                || receiver instanceof Cleaner) {
            return true;
        }
        return receiver instanceof BaseStream && ((BaseStream<?, ?>) receiver).isParallel();
    }

    /**
     * Checks whether the given static receiver returns or executes asynchronously the supplied
     * callbacks.
     *
     * @param receiver the static call receiver
     * @return {@code true} when the callbacks supplied to the receiver may run on another thread
     */
    static boolean isAsyncStaticReceiver(final Class<?> receiver) {
        return CompletionStage.class.isAssignableFrom(receiver)
                || BaseStream.class.isAssignableFrom(receiver)
                || receiver == Thread.class
                || receiver == ForkJoinTask.class
                || receiver == Collectors.class
                || receiver == Collector.class;
    }

    /**
     * Wraps in place the functional interface arguments of the given call.
     *
     * @param method the resolved method
     * @param arguments the call arguments
     */
    static void wrap(final Method method, final Object[] arguments) {
        if (arguments == null || arguments.length == 0) {
            return;
        }
        List<GroovyInterceptor> interceptors = GroovyInterceptor.getApplicableInterceptors();
        if (interceptors.isEmpty()) {
            return;
        }

        GroovyInterceptor interceptor = interceptors.get(0);
        Class<?>[] types = method.getParameterTypes();
        for (int i = 0; i < arguments.length && i < types.length; i++) {
            Class<?> type = types[i];
            if (isFunctionalInterface(type)
                    && !Executor.class.isAssignableFrom(type)
                    && (arguments[i] instanceof Closure || type.isInstance(arguments[i]))) {
                arguments[i] = wrapCallback(type, arguments[i], interceptor);
            }
        }
    }

    private static boolean isFunctionalInterface(final Class<?> type) {
        if (!type.isInterface()) {
            return false;
        }
        int abstractMethods = 0;
        for (Method method : type.getMethods()) {
            if (Modifier.isAbstract(method.getModifiers()) && method.getDeclaringClass() != Object.class) {
                abstractMethods++;
            }
        }
        return abstractMethods == 1;
    }

    private static Object wrapCallback(
            final Class<?> type,
            final Object target,
            final GroovyInterceptor interceptor) {

        InvocationHandler handler = (proxy, method, args) -> {
            if (method.getDeclaringClass() == Object.class) {
                return invokeObjectMethod(proxy, method, args, target);
            }
            return runIntercepted(interceptor, () -> invokeTarget(target, method, args));
        };
        return Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] { type }, handler);
    }

    private static Object invokeObjectMethod(
            final Object proxy,
            final Method method,
            final Object[] args,
            final Object target) {

        switch (method.getName()) {
            case "equals":
                return proxy == args[0];
            case "hashCode":
                return System.identityHashCode(proxy);
            case "toString":
                return target.toString();
            default:
                throw new UnsupportedOperationException(method.getName());
        }
    }

    private static Object invokeTarget(
            final Object target,
            final Method method,
            final Object[] args) throws Throwable {

        if (target instanceof Closure) {
            Object result = ((Closure<?>) target).call(args == null ? new Object[0] : args);
            return convertResult(result, method.getReturnType());
        }
        try {
            return method.invoke(target, args);
        } catch (InvocationTargetException e) {
            throw e.getCause();
        }
    }

    private static Object convertResult(final Object result, final Class<?> returnType) {
        if (returnType == void.class || returnType == Void.class) {
            return null;
        }
        return DefaultTypeTransformation.castToType(result, returnType);
    }

    static Object runIntercepted(
            final GroovyInterceptor interceptor,
            final ThrowingSupplier action) throws Throwable {

        List<GroovyInterceptor> current = GroovyInterceptor.getApplicableInterceptors();
        if (current.size() == 1 && current.get(0) == interceptor) {
            return action.get();
        }

        // A pooled thread may still carry the interceptor inherited when it was created; make sure
        // that the sandbox which created the callback is the one enforcing the checks.
        GroovyInterceptor previous = current.isEmpty() ? null : current.get(0);
        if (previous != null) {
            previous.unregister();
        }
        interceptor.register();
        try {
            return action.get();
        } finally {
            interceptor.unregister();
            if (previous != null) {
                previous.register();
            }
        }
    }

    @FunctionalInterface
    interface ThrowingSupplier {

        Object get() throws Throwable;
    }
}
