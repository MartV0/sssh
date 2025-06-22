# Proposal

**PROJECT REPORT IN REPORT.pdf**

From Martijn Voordouw (2931044) and Fyor Lambermont (0022497)

## Problem statement

SSH is not quantum safe as all the asymmetric encryption schemes are not quantum safe. On top of that the most used implementation openssh is written in C which is not a memory safe language. To solve these two potential security issues we will create a SSH alternative in rust, featuring quantum safe encryption schemes.

## Approach

We will choose and motivate a Rust library (pure Rust, without language bindings and implementation in for example C) for a post-quantum encryption algorithm. This will be used for the base of SSH, a private and public keypair to execute commands remotely. Another rust library will be chosen for an asymmetric encryption scheme, which will be used after the initial handshake using a symmetric encryption scheme. 

The project will not be a reimplementation of SSH, but a new design inspired by SSH. This means we will have to make our own design choices, of course inspired by those of SSH and motivated by research. Research into the workings of SSH will have to be performed.

The networking, authorization, displaying and everything except the encryption algorithms will be implemented by ourselves. We decided to avoid implementing encryption algorithms because implementing them securely is difficult, avoiding cache side channels and such.

A possible extension, or continuation, would be to implement SCP over our new SSH protocol. SCP stands for secure copy, a command to safely copy files from one machine to another. This is not currently planned in our scope.

## Risk analysis

In this project, many features come together in a difficult language. Security, networking, file IO and shell IO.

You can use any terminal program such as vim over a SSH connection, because everything written to the shell screen is sent over SSH. We have yet to discover how this works and how hard this is to implement.

We have to stay very aware of security, a flawed implementation could cause remote code execution and impersonation.
